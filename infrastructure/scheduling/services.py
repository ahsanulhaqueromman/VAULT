"""Scheduling - changes: stored settings, the retry queue and the automatic-backup timer (scheduler_tick).
The rules are in domain/scheduling/rules.py; the Settings page goes through application/scheduling."""
from contextlib import contextmanager
import json
import logging
import threading
import time
from datetime import datetime
from datetime import timezone as dt_timezone

from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

from domain.scheduling import rules
from infrastructure.scheduling.models import AppSetting
from infrastructure.scheduling.selectors import (RETRY_INFO_KEY, all_settings, get_id_list, get_json_dict,
                                                 get_json_list, get_setting, retry_info)
from infrastructure.shared.db_locks import advisory_xact_lock

_RETRY_LOCK = threading.Lock()
_RETRY_ADVISORY_KEY = 0x5641554C54525459   # "VAULTRTY" in hex


def _safe_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


@contextmanager
def _retry_guard():
    with _RETRY_LOCK, advisory_xact_lock(_RETRY_ADVISORY_KEY):
        yield


# ---------- retry queue (docs/architecture/BACKUP_RELIABILITY.md); reading it: selectors.retry_info ----------
# Membership: "pending_backup_device_ids" (a list of device ids). Per device, "retry_info" keeps why it waits
# and when it is tried next. The rules: domain/scheduling/rules.py apply_job_results.
def update_retry_queue(results, intended=(), cancelled=False, *, interrupted=False):
    """Apply one job's results to the retry queue and store it. Returns the ids that now wait for a retry."""
    now = time.time()
    with _retry_guard():
        pending, info = rules.apply_job_results(get_id_list("pending_backup_device_ids"), retry_info(), results,
                                                intended, cancelled, now, settings.RECONNECT_RETRY_SECONDS,
                                                settings.RETRY_MAX_DAYS, interrupted=interrupted)
        from infrastructure.devices.queries import backup_disabled_ids
        paused = backup_disabled_ids(pending)
        pending = set(pending) - paused
        info = {k: v for k, v in info.items() if int(k) not in paused}
        _store_retries(pending, info)
        return pending


def _store_retries(pending, info):
    """Under _retry_guard, keep the wake-up time tied to the earliest device deadline."""
    earliest = min((_safe_float(info.get(str(i), {}).get("next")) for i in pending), default=0)
    put_settings({"pending_backup_device_ids": json.dumps(sorted(pending)), RETRY_INFO_KEY: json.dumps(info),
                  "pending_retry_after": str(earliest)})


def put_settings(values):
    from django.db import transaction
    with transaction.atomic():
        for key, value in values.items():
            AppSetting.objects.update_or_create(key=key, defaults={"value": value})


def is_due(values, now=None):
    """True when the schedule says a backup of every device should start now."""
    return rules.is_due(values, now or datetime.now(timezone.get_current_timezone()))


def _record_expirations(devices, days):
    """Persist an audit row per device in the same transaction as removal from the queue."""
    from infrastructure.audit.models import AuditEvent
    AuditEvent.objects.bulk_create([
        AuditEvent(username="System", action="backup.retry_expired", target=d.ip,
                   detail=f"Device #{d.id} offline for over {days} days. Automatic retries stopped.")
        for d in devices
    ], batch_size=500)


def _notify_expirations(expired, days):
    from core.alerts import send_alert
    from infrastructure.devices.queries import maintenance_ids
    try:
        muted = maintenance_ids()
        addresses = [d.ip for d in expired if d.id not in muted]
        if addresses:
            send_alert(f"VAULT stopped retrying {len(addresses)} offline device(s)",
                       f"Offline for over {days} days. Check reachability and run a backup. "
                       + ", ".join(addresses[:25]) + (" (see audit log for all devices)" if len(addresses) > 25 else ""))
    except Exception:
        logging.getLogger("dbms").exception("Could not notify operators of expired retries")


def _record_probe_changes(candidates, results, reserved, now):
    """Time an outage during a back-off without consuming or resetting SSH attempts."""
    changes = {}
    for device, result in zip(candidates, results):
        key = str(device.id)
        entry = reserved[key]
        if entry.get("kind") == "offline":
            continue
        down = not result.get("up")
        if down != ("offline_since" in entry):
            changes[key] = down
    if not changes:
        return
    with _retry_guard():
        current = retry_info()
        for key, down in changes.items():
            # Another job may have removed or rescheduled this entry during the ping.
            if current.get(key) != reserved[key]:
                continue
            if down:
                current[key]["offline_since"] = now
            else:
                current[key].pop("offline_since", None)
        put_settings({RETRY_INFO_KEY: json.dumps(current)})


def scheduler_tick():
    """One check of the timer: start a backup of every device when the schedule says it is due."""
    # imported here because backups.jobs imports this module (avoids a circular import)
    from infrastructure.backups.backup_jobs import job_running, start_job
    from infrastructure.devices import queries as devices

    # Daily run_retention owns the calendar cutoff. Volume must never shorten it.
    # Recover database state from a prior process crash before deciding what to run.
    from infrastructure.backups.backup_jobs import close_stale_jobs
    close_stale_jobs()
    if job_running():
        return

    # Missed-run recovery: retry ONLY the devices whose scheduled backup failed.
    # Never re-run the entire device inventory for recovery. Device IDs remain stable
    # if an IP address is edited.
    pending_ids = get_json_list("pending_backup_device_ids")
    try:
        retry_after = float(get_setting("pending_retry_after") or 0)
    except (TypeError, ValueError):
        retry_after = 0
    if pending_ids and time.time() >= retry_after:
        from infrastructure.monitoring.services import ping_many
        with _retry_guard():
            pending_ids = get_json_list("pending_backup_device_ids")
            candidates = [d for d in devices.devices_with_pks(pending_ids) if d.backup_enabled]
            info, now = retry_info(), time.time()
            existing_ids = {int(d.id) for d in candidates}
            gone = {int(i) for i in pending_ids if str(i).isdigit()} - existing_ids
            if gone:
                info = {k: v for k, v in info.items() if not (str(k).isdigit() and int(k) in gone)}
            kept_ids, info, expired = rules.prune_expired_offline(existing_ids, info, now, settings.RETRY_MAX_DAYS)
            expired_devices = [d for d in candidates if d.id in expired]
            if expired_devices:
                _record_expirations(expired_devices, settings.RETRY_MAX_DAYS)
            # Reserve only due probes before releasing the lock for network I/O. Other jobs can
            # safely update the queue while these probes run without losing a device's deadline.
            candidates = [d for d in candidates if d.id in kept_ids
                          and _safe_float(info.get(str(d.id), {}).get("next")) <= now]
            for device in candidates:
                info.setdefault(str(device.id), {})["next"] = now + settings.RECONNECT_RETRY_SECONDS
            _store_retries(kept_ids, info)
        if expired_devices:
            _notify_expirations(expired_devices, settings.RETRY_MAX_DAYS)
        # Recheck only the due devices concurrently (default every 60 seconds).
        # Never open SSH until ICMP is successful; the backup job performs a fresh
        # preflight immediately before SSH to avoid racing a device power-off.
        ping_results = ping_many([device.ip for device in candidates], recheck=False) if candidates else []
        close_old_connections()
        _record_probe_changes(candidates, ping_results, info, now)
        retry_devices = [device for device, result in zip(candidates, ping_results) if result.get("up")]
        if retry_devices and start_job(retry_devices, "retry-after-reconnect"):
            return

    # Back up added or edited devices once the running job and any due retries finish.
    queued_ids = get_json_list("queued_backup_device_ids")
    if queued_ids:
        from infrastructure.backups.backup_jobs import drop_queued_ids
        queued_devices = [d for d in devices.devices_with_pks(queued_ids) if d.backup_enabled]
        # Drop paused/deleted IDs even when the queue contains other eligible devices.
        waiting = {d.id for d in queued_devices}
        drop_queued_ids([i for i in queued_ids if str(i).isdigit() and int(i) not in waiting])
        if queued_devices and start_job(queued_devices, reason="device-added-queue"):
            return
        if not queued_devices:
            drop_queued_ids(queued_ids)

    # One-time initial rollout: after the operator explicitly enables it with the
    # configure_auto_backup management command, back up the current inventory once.
    # This is a read-only SSH collection job; it does not push configuration to devices.
    if get_setting("initial_backup_pending") == "1":
        all_devices = [d for d in devices.devices_by_id() if d.backup_enabled]
        if not all_devices:
            put_settings({"initial_backup_pending": "0"})
        elif start_job(all_devices, reason="initial-rollout"):
            return  # job creation commits the schedule marker with the workload

    # One global schedule applies to every configured device (re-read settings after ping_many).
    values = all_settings()
    due_global = is_due(values)
    due_devices = [d for d in devices.devices_by_id() if d.backup_enabled] if due_global else []
    if due_global:
        if due_devices:
            start_job(due_devices, "scheduled")  # start_job advances the schedule atomically
        else:
            put_settings({"sched_last": str(time.time())})


# ---------- backup on configuration change (System Settings switch "change_backup") ----------
CHANGE_TRIED_KEY = rules.CHANGE_TRIED_KEY


def change_backup_tick():
    """Once a minute: when the switch is on, back up the devices whose configuration changed (Session Log) after
    their last good backup: 2 minutes after a save, 10 minutes after the last change, and never later than
    20 minutes after the first one (rules.change_backups_due). Read-only, like every backup; waits while another
    backup job runs."""
    from infrastructure.backups.backup_jobs import job_running, start_job
    from infrastructure.backups.selectors import newest_good_backups
    from infrastructure.commandlog.store import DjangoSessionLogStore
    from infrastructure.devices import queries as devices

    values = all_settings()
    if values["change_backup"] != "1" or job_running():
        return
    now = time.time()
    try:
        since = float(values["change_backup_since"] or 0)
    except ValueError:
        since = 0
    start = max(since, now - rules.CHANGE_LOOKBACK_S)
    store, start_at = DjangoSessionLogStore(), datetime.fromtimestamp(start, dt_timezone.utc)
    if not store.last_changes(start_at):
        return
    # real changes only: a save, the lines it writes itself and the answer to its prompt are not changes
    real, saved_at, _autosave = store.change_state(start_at)
    changes = {ip: [ts.timestamp() for ts in times] for ip, times in real.items()}
    if not changes:
        return
    saved = {ip: ts.timestamp() for ip, ts in saved_at.items()}
    good = {ip: ts.timestamp() for ip, ts in newest_good_backups(changes.keys()).items()}
    tried = rules.prune_tried({ip: _safe_float(t) for ip, t in get_json_dict(CHANGE_TRIED_KEY).items()}, now)
    due = rules.change_backups_due(changes, good, tried, now, since, saved)
    by_ip = {d.ip: d for d in devices.devices_with_ips(due) if d.backup_enabled}      # only devices in Device Inventory
    targets = [by_ip[ip] for ip in due if ip in by_ip][:rules.CHANGE_MAX_DEVICES]
    if not targets or not start_job(targets, "config-change"):
        return
    tried.update({d.ip: now for d in targets})
    put_settings({CHANGE_TRIED_KEY: json.dumps(tried), "change_backup_last": str(now),
                  "change_backup_last_count": str(len(targets))})
