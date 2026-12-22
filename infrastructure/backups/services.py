"""Back up one device and save a snapshot only when the normalized config changes.

All-or-nothing rule: a backup changes the database and the backup folder ONLY when it completed.
  * Completed (saved or unchanged): the log line, the device status / name and the new configuration
    file are written together in ONE database transaction. The file is written to a hidden temporary
    name first and renamed into place inside that transaction, so either both exist or neither does.
  * Not completed (offline, login refused, SSH dropped, command rejected, database error ...): nothing
    is saved and the device's name and saved configurations stay exactly as they were. Only the failure
    itself is logged (a log line plus the FAILED status), so operators can see what went wrong.
  * Stopped by an operator, or abandoned after a hang: nothing at all is written for that device, even
    if its SSH session answers later.
  * Much smaller than the last saved configuration (domain/backups/config_guard.py): not saved, logged as a
    failure for a person; backing up only that device by hand accepts it.
"""
import logging
import re
import threading
from datetime import datetime

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from infrastructure.backups import ssh_client
from infrastructure.backups import repositories as storage
from infrastructure.backups.models import BackupLog, ConfigChange, Status
from domain.backups import change_alert
from domain.backups.config_guard import shrink_problem
from domain.backups.folder_ownership import NAME_MAX, folder_for

logger = logging.getLogger("dbms")
GOOD_STATUSES = (Status.SUCCESS, Status.UNCHANGED)      # a completed backup (= selectors.GOOD)

# Lines that change on every run although the configuration did not. They are ignored when deciding
# whether a configuration changed (so no duplicate backup is saved) and in the change report.
VOLATILE = re.compile(
    # comment lines ("!", "!!", "#", "##", ":") carrying save / commit times: IOS, IOS XR, NX-OS, Junos, ASA
    r"(?i)^\s*(?:[#!:]+\s*(?:last configuration|last commit|nvram config|written by|saved\b|\d{4}-\d{2}-\d{2}"
    r"|[a-z]{3}/\d{1,2}/\d{4}|time:)"
    # IOS XR (and some others) print the clock as the first line: "Thu Nov 12 11:26:40.286 UTC"
    r"|(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}"
    r"\s+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+\d{4})?(?:\s+[a-z]{2,5}(?:[+-]\d{1,2}(?::?\d{2})?)?)?(?:\s+\d{4})?\s*$"
    r"|ntp clock-period|building configuration|current configuration\s*:|using \d+ out of \d+ bytes)")

NOTHING_SAVED = "Nothing was saved and the previous backup is still the latest."
STOPPED_MESSAGE = ("Stopped by an operator before this device finished. Nothing was saved and the device "
                   "record was not changed.")


class BackupStopped(Exception):
    """The job was stopped while this device was still running: discard everything."""


class SaveFailed(Exception):
    """The configuration was read but could not be stored; everything was rolled back."""


class ConfigShrunk(Exception):
    """The configuration read is much smaller than the last saved one: not saved, a person decides."""


_CLAIMS, _CLAIMS_LOCK = {}, threading.Lock()     # folder -> address, for devices of one job racing in parallel


def _release_claim(name, ip):
    if not name:
        return
    with _CLAIMS_LOCK:
        if _CLAIMS.get(name.lower()) == ip:
            _CLAIMS.pop(name.lower(), None)


def backup_folder_name(device, wanted):
    """The folder this device's backups go into (domain.backups.folder_ownership): the hostname it reports,
    unless that folder already belongs to another device address."""
    from infrastructure.devices import queries as devices
    # cut BEFORE looking the owner up: folders and log names are at most NAME_MAX long, so a longer hostname
    # that starts with another device's folder name would otherwise miss its owner and write into that folder
    wanted = storage.safe_name(storage.safe_name(wanted)[:NAME_MAX])
    key = wanted.lower()
    with _CLAIMS_LOCK:
        owner = (BackupLog.objects.filter(name__iexact=wanted, status__in=(Status.SUCCESS, Status.UNCHANGED))
                 .order_by("-id").values_list("ip", flat=True).first()) or _CLAIMS.get(key)
        if not owner:
            owner = devices.owner_ip_by_name(wanted, exclude_ip=device.ip)
        in_inventory = bool(owner) and owner != device.ip and bool(devices.devices_with_ips([owner]))
        name = folder_for(wanted, device.ip, owner, in_inventory)
        _CLAIMS.setdefault(name.lower(), device.ip)
    return name


def normalize(text):
    return "\n".join(l.rstrip() for l in text.splitlines() if not VOLATILE.match(l))


def _stopped(abort):
    return abort is not None and abort.is_set()


def _devices():
    """The device store (the devices app's adapter): last status, time and hostname of a backed-up device."""
    from infrastructure.devices.repositories import DjangoDeviceRepository
    return DjangoDeviceRepository()


def commit_result(device, name, status, message, *, staged=None, abort=None, replacement_id=None):
    """Record a COMPLETED backup in one transaction: log line + device status/name (+ publish the file).

    Raises when anything fails; then nothing of it is kept (database rolled back, file removed)."""
    name = (name or "")[:100]              # BackupLog.name / Device.name are 100 chars; PostgreSQL rejects more
    try:
        with transaction.atomic():
            if _stopped(abort):
                raise BackupStopped()
            BackupLog.objects.create(ip=device.ip, name=name, status=status, message=message)
            _devices().record_backup_status(device.id, status, name, expected_ip=device.ip)
            if staged is not None:
                if replacement_id:
                    from infrastructure.devices.models import Replacement
                    Replacement.objects.filter(pk=replacement_id, device_id=device.id).update(snapshot_at=staged.when)
                storage.publish_staged(staged)          # last step: a failed rename rolls the rows back
    except BaseException as exc:
        if staged is not None:
            storage.discard_staged(staged)              # also covers a commit that failed after the rename
        if isinstance(exc, (BackupStopped, SaveFailed)) or not isinstance(exc, Exception):
            raise
        # the technical reason goes to the server log only; the screen gets a plain, safe sentence
        logger.exception("Could not store the backup of %s", device.ip)
        what = "the backup folder could not be written" if isinstance(exc, OSError) else "the database did not accept the record"
        raise SaveFailed(f"The configuration was read from the device, but it could not be stored ({what}; "
                         f"details are in the server log). {NOTHING_SAVED}") from exc


def change_alert_on():
    """System Settings > Changes to review (on unless an administrator turned it off)."""
    from infrastructure.scheduling.selectors import get_setting
    return get_setting("change_alert") != "0"


def _changed_by(ip, since):
    """Users the Session Log saw change the device since `since` (at most 5)."""
    try:
        from infrastructure.commandlog.models import CommandEvent
        users = (CommandEvent.objects.filter(device_ip=ip, kind="change", received_at__gte=since)
                 .order_by("received_at").values_list("username", flat=True)[:500])
        return list(dict.fromkeys(u for u in users if u))[:5]
    except Exception:
        logger.info("Changes to review: the Session Log could not be read", exc_info=True)
        return []


def record_change(device, name, last, staged, new_text):
    """Open a "change to review" for a backup that saved a changed configuration. Never raises: the backup is
    already saved, and a failure here only loses the reminder."""
    try:
        if not change_alert_on():
            return None
        folder = storage.device_folder(name)
        since = datetime.fromtimestamp(last.stat().st_mtime, tz=timezone.get_current_timezone())
        added, removed = change_alert.line_counts(normalize(storage.read_text(last)), normalize(new_text))
        return ConfigChange.objects.create(
            ip=device.ip, name=folder.name[:100], file=staged.rel[:300],     # the folder, as Diff opens it
            previous=last.relative_to(folder).as_posix()[:300], added=added, removed=removed,
            changed_by=", ".join(_changed_by(device.ip, since))[:300], at=staged.when)
    except Exception:
        logger.exception("Could not record the configuration change of %s", device.ip)
        return None


def review_change(change_id, username):
    """Mark one change reviewed -> {ip, name, file} or None when there is no such open change."""
    row = ConfigChange.objects.filter(pk=change_id, reviewed_at__isnull=True).first()
    if row is None:
        return None
    updated = ConfigChange.objects.filter(pk=row.pk, reviewed_at__isnull=True).update(
        reviewed_at=timezone.now(), reviewed_by=username[:150])
    if not updated:
        return None
    return {"ip": row.ip, "name": row.name, "file": row.file}


def review_all_changes(username):
    """Mark every open change reviewed -> how many."""
    return ConfigChange.objects.filter(reviewed_at__isnull=True).update(reviewed_at=timezone.now(),
                                                                       reviewed_by=username[:150])


def record_failure(device, label, message):
    """Log a backup that did NOT complete. Only the log line and the FAILED status are written:
    the device name and its saved configurations are left untouched. Never raises."""
    try:
        with transaction.atomic():
            BackupLog.objects.create(ip=device.ip, name=(label or "")[:100], status=Status.FAILED, message=message)
            _devices().record_backup_status(device.id, Status.FAILED, expected_ip=device.ip)
    except Exception:
        logger.exception("Could not write the failure log for %s", device.ip)


def finalize_failure(device, label, message):
    """Write a FINAL failure: the log line and the FAILED status. The alert is sent once per job, for all its
    devices together (backup_jobs.send_job_alert)."""
    record_failure(device, label, message)


def _result(device, name, status, **extra):
    return {"device_id": device.id, "ip": device.ip, "name": name, "status": status, **extra}


def _stopped_result(device, label):
    return _result(device, label, "CANCELLED", message=STOPPED_MESSAGE)


def backup_device(device, reason="", preflight=None, abort=None, defer_retryable=False):
    """Back up one device. `abort` (threading.Event) is set by the job when an operator presses Stop backup.

    Nothing reaches the database before the outcome is final: a complete backup is saved in one transaction,
    and a failure is written once it is final. With `defer_retryable` (the job's first pass) a temporary or
    login failure is NOT written: the row carries "deferred": True and the job writes it only if the second
    try fails as well (finalize_failure).
    The job also hands over, on `abort`: its LoginGuard (`login_guard`, limits rejected logins per username) and
    `accept_smaller` (an operator backed up only this device: a much smaller configuration is saved)."""
    label = device.name or device.ip
    suffix = f" ({reason})" if reason else ""
    try:
        from core.netguard import resolve_allowed_host
        # Batch jobs pass a completed preflight result so every device is pinged before
        # the SSH phase begins. Single-device calls can still perform their own check.
        approved_ip = (preflight.get("approved_ip") if preflight is not None
                       else resolve_allowed_host(device.ip))
        if not approved_ip:
            message = ("The device address could not be resolved, or it is a reserved address that backups may "
                       "not connect to. Check the IP address or hostname. " + NOTHING_SAVED)
            record_failure(device, label, message)
            return _result(device, label, Status.FAILED, message=message, offline=False, failure="permanent")

        # Normal automatic/manual backup: ICMP pre-check prevents pointless SSH attempts
        # to powered-off devices. Explicit manual Force SSH bypasses only this pre-check.
        if reason != "manual-force":
            if preflight is not None:
                reachability = preflight.get("ping") or {"up": False, "ms": None}
            else:
                from infrastructure.monitoring.services import ping_host
                reachability = ping_host(approved_ip)
            if not reachability.get("up"):
                message = ("Device is offline: it did not answer ping, so no SSH login was attempted. "
                           + NOTHING_SAVED + " It waits in the retry queue and is backed up as soon as it answers.")
                record_failure(device, label, message)
                return _result(device, label, Status.FAILED, message=message, offline=True, failure="offline")

        if _stopped(abort):
            return _stopped_result(device, label)
        from core.netguard import inventory_mode
        from infrastructure.devices.models import Device, Replacement
        # A queued SSH task can outlive the preflight ping. Check the row again without
        # re-resolving DNS or sending credentials to an address reassigned to another device.
        if inventory_mode() and not Device.objects.filter(pk=device.id, ip=device.ip).exists():
            return _result(device, label, Status.FAILED, message="Device address changed or was removed. "
                           + NOTHING_SAVED, offline=False, failure="permanent")
        replacement = Replacement.objects.filter(
            device_id=device.id, ip=device.ip
        ).order_by("-id").first()
        if replacement and replacement.snapshot_at:
            replacement = None
        fetched = ssh_client.fetch_config(device, approved_ip=approved_ip,
                                          login_guard=getattr(abort, "login_guard", None))
        if _stopped(abort):                  # the session answered after Stop backup: discard what it read
            return _stopped_result(device, label)

        name = backup_folder_name(device, fetched.hostname or device.name or fetched.prompt or device.ip.replace(".", "_"))
        try:
            now = timezone.localtime()
            last = storage.latest_file(storage.device_folder(name))
            previous = normalize(storage.read_text(last)) if last else None
            current = normalize(fetched.text)
            if not current.strip():
                raise SaveFailed("Empty configuration received. No snapshot was saved.")
            if not replacement and previous is not None and previous == current:
                last_dt = storage._snapshot_datetime(last)
                changed = last_dt.strftime("%Y-%m-%d %H:%M:%S")
                message = (f"No configuration change since {changed}; the saved version {last.name} is kept "
                           f"as the latest{suffix}")
                commit_result(device, name, Status.UNCHANGED, message, abort=abort)
                try:                             # day metadata for the Backups tree; the database is already correct
                    meta = storage.record_unchanged(name, now, last, changed)
                except Exception:
                    logger.exception("Could not write run.json for %s", name)
                    meta = {"last_change_date": changed}
                return _result(device, name, Status.UNCHANGED, last_change_date=meta.get("last_change_date") or changed)

            if previous is not None and not getattr(abort, "accept_smaller", False):
                if problem := shrink_problem(previous, current, settings.SHRINK_GUARD_PERCENT):
                    raise ConfigShrunk(f"{problem} If the configuration really was reduced, back up only this device "
                                       f"(select it alone, then Back up now) to accept it. {NOTHING_SAVED}")
            staged = storage.stage_backup(name, fetched.text, now)
            action = "Replacement snapshot" if replacement else "Configuration changed"
            commit_result(device, name, Status.SUCCESS,
                          f"{action}; new version saved as {staged.rel}{suffix}", staged=staged, abort=abort,
                          replacement_id=replacement.pk if replacement else None)
            try:                                 # checksum + run.json + pruning; the backup itself is already safe
                if storage.finalize_backup(staged):
                    drop_changes_without_files([storage.device_folder(name)])
            except Exception:
                logger.exception("Saved %s but could not write its checksum / day metadata", staged.rel)
            if previous != current and last and last.exists():
                record_change(device, name, last, staged, fetched.text)
            return _result(device, name, Status.SUCCESS, file=staged.rel)
        finally:
            _release_claim(name, device.ip)
    except BackupStopped:
        return _stopped_result(device, label)
    except SaveFailed as exc:
        message, kind = str(exc), "transient"
    except ConfigShrunk as exc:
        message, kind = str(exc), "permanent"
    except Exception as exc:
        message, kind = ssh_client.explain_failure(exc, device), ssh_client.failure_kind(exc)
    if defer_retryable and kind in ("transient", "auth"):
        # Not final yet: the job tries this device again; nothing is written to the database now.
        return _result(device, label, Status.FAILED, message=message, failure=kind, deferred=True)
    finalize_failure(device, label, message)
    return _result(device, label, Status.FAILED, message=message, failure=kind)


# ---------- operator actions (called by views.py) ----------
# backup_jobs.py imports this module, so the job runner is imported inside the functions (no import cycle).
def start_manual_backup(ids, force_ssh, started_by):
    """Start a backup of the selected devices (all when none are selected). Returns (job id, device count).
    Force mode only skips the ping pre-check; SSH host-key and security checks still apply."""
    from infrastructure.devices import queries as devices
    from core.exceptions import ApiError
    from infrastructure.backups.backup_jobs import start_job
    targets = devices.devices_with_ids(ids)
    if not targets:
        raise ApiError(400, "No devices selected")
    job_id = start_job(targets, reason="manual-force" if force_ssh else "manual", started_by=started_by)
    if not job_id:
        raise ApiError(409, "A backup is already running. Please wait for it to finish.")
    return job_id, len(targets)


def stop_backup():
    """Stop the running backup (devices that have not started are skipped). Returns the job id."""
    from core.exceptions import ApiError
    from infrastructure.backups.backup_jobs import cancel_job
    job_id = cancel_job()
    if not job_id:
        raise ApiError(404, "No backup is running")
    return job_id


# A "change to review" points at two saved files (the new version and the one before it); once either is
# deleted its Diff cannot open, so every way of deleting backups below also removes those entries.
def delete_version(device, filename):
    path = storage.resolve(device, filename)
    folder = storage.folder_of(device)
    rel = path.relative_to(folder).as_posix()
    storage.delete_file(path)
    ConfigChange.objects.filter(name=folder.name).filter(Q(file=rel) | Q(previous=rel)).delete()


def delete_device_backups(device):
    """Delete every saved version of one device folder. Returns (folder name, files deleted)."""
    folder = storage.folder_of(device)
    count = storage.delete_folders([folder])
    ConfigChange.objects.filter(name=folder.name).delete()
    return folder.name, count


def delete_selected_backups(names):
    """Delete every saved version of the chosen devices. Returns (folders, files deleted)."""
    folders = storage.folders_of(names)
    count = storage.delete_folders(folders)
    ConfigChange.objects.filter(name__in=[f.name for f in folders]).delete()
    return len(folders), count


def delete_all_backups():
    """Delete every backup of every device. Returns the number of files deleted."""
    count = storage.delete_folders([f for f, _ in storage.device_folders()])
    ConfigChange.objects.all().delete()
    return count


# ---------- log housekeeping (called by the scheduler and the background retention task) ----------
def trim_log_table(keep=20000):
    """Keep the log table from growing forever: only the newest `keep` rows stay, plus each device's newest
    saved / unchanged line. That line is the device's last good backup (Dashboard: backup age, changed since
    the last backup; backup on change): a device that has failed for weeks must not turn into "never backed up"."""
    if keep <= 0:
        return
    from django.db.models import Exists, OuterRef
    cutoff = list(BackupLog.objects.order_by("-id").values_list("id", flat=True)[keep - 1:keep])
    if cutoff:
        newer_good = BackupLog.objects.filter(ip=OuterRef("ip"), status__in=GOOD_STATUSES, id__gt=OuterRef("id"))
        (BackupLog.objects.filter(id__lt=cutoff[0])
         .exclude(Q(status__in=GOOD_STATUSES) & ~Exists(newer_good)).delete())


def prune_old_logs(now=None):
    """Delete backup log rows older than the number of months set on the Settings page. Returns rows removed.
    Only the Activity Logs records are removed here (old configuration files: prune_old_backup_files; the audit
    trail: infrastructure.audit.services.prune_old_audit; all the same setting)."""
    from infrastructure.scheduling.selectors import retention_cutoff, retention_months
    cutoff = retention_cutoff(now)
    if cutoff is None:
        return 0
    from django.db.models import Exists, OuterRef
    # each device's newest good line stays, like its newest configuration file (prune_old_backup_files)
    newer_good = BackupLog.objects.filter(ip=OuterRef("ip"), status__in=GOOD_STATUSES, id__gt=OuterRef("id"))
    removed, _ = (BackupLog.objects.filter(ts__lt=cutoff)
                  .exclude(Q(status__in=GOOD_STATUSES) & ~Exists(newer_good)).delete())
    removed += ConfigChange.objects.filter(reviewed_at__lt=cutoff).delete()[0]    # reviewed ones; open ones stay
    if removed:
        logger.info("Removed %s backup log entries older than %s months", removed, retention_months())
    return removed


def prune_old_backup_files(now=None):
    """Delete saved configuration files older than the number of months set on the Settings page
    (the same "Keep logs and backup files for" choice as the Activity Logs). The newest file of every
    device is always kept.
    Returns the number of files removed."""
    from infrastructure.scheduling.selectors import retention_cutoff, retention_months
    cutoff = retention_cutoff(now)
    if cutoff is None:
        return 0
    folders = []
    removed, freed = storage.prune_older_than(cutoff.timestamp(), removed_from=folders)
    drop_changes_without_files(folders)
    if removed:
        logger.info("Removed %s configuration files older than %s months (%.1f MiB); the newest file of "
                    "every device was kept", removed, retention_months(), freed / 1024 ** 2)
    return removed


def run_retention(now=None):
    """Daily housekeeping: old Activity Logs rows and old saved configuration files."""
    for task in (prune_old_logs, prune_old_backup_files):
        try:
            task(now)
        except Exception:
            logger.exception("Retention task %s failed", task.__name__)


# ---------- backup file index (see storage.versions) ----------
def warm_backup_index():
    """Read every device's backup folder once (called right after start by the background threads)."""
    storage.summaries()


def backup_files_changed(folder):
    """Tell the version index that snapshots under `folder` were added or removed outside the app's own
    save/delete functions (manage.py backup_retention)."""
    storage._changed(folder)
    drop_changes_without_files([folder])


def drop_changes_without_files(folders):
    """Remove the "changes to review" of these device folders whose new or previous version file is gone
    (deleted by retention or outside the app): their Diff could no longer open. Returns how many."""
    from pathlib import Path
    gone = []
    for folder in folders:
        folder = Path(folder)
        gone += storage.missing_files(folder, ConfigChange.objects.filter(name=folder.name)
                                      .values_list("id", "file", "previous"))
    return ConfigChange.objects.filter(pk__in=gone).delete()[0] if gone else 0
