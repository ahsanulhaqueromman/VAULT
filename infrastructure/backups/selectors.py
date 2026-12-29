"""Backups - read layer: jobs, logs, saved versions on disk, reports and the numbers other apps show.

Selectors only read (database, or the backup files through repositories.py); they never change anything.
"""
import difflib
import json
import ipaddress
from datetime import datetime, time as dtime, timedelta

from django.conf import settings
from django.db.models import Count, F, Max, Q
from django.utils import timezone

from core.exceptions import ApiError
from core.utils import fmt_dt
from infrastructure.devices import queries as devices
from infrastructure.scheduling import selectors as scheduling

from infrastructure.backups import repositories as storage
from infrastructure.backups import ip_candidate_index
from domain.backups import change_alert, secret_masking
from infrastructure.backups.models import BackupJob, BackupLog, ConfigChange, RecoveryPoint
from domain.backups.job_summary import summarize, unattempted

GOOD = ("SUCCESS", "UNCHANGED")
LOG_PERIODS = {"24H": 1, "7D": 7, "30D": 30, "90D": 90}
JOB_REASONS = {"manual-reduced": "Manual backup (reduction approved)",
               "manual": "Manual backup", "manual-force": "Manual backup (forced SSH)", "scheduled": "Scheduled backup",
               "device-added": "New device", "device-edited": "Device edited",
               "device-replaced": "Device replacement", "device-added-queue": "Inventory update (queued)",
               "initial-rollout": "Initial rollout", "retry-after-reconnect": "Retry after reconnect",
               "config-change": "Configuration change"}


# ---------- jobs ----------
PHASE_KEY = "backup_job_phase"     # "<job id>|<text>": e.g. its second pass, shown in the job chip


def unfinished_job():
    """The newest job that has not finished, or None (jobs.close_stale_jobs closes the dead ones)."""
    return (BackupJob.objects.filter(finished=False).only("id", "total", "done", "reason")
            .order_by("-created").first())


def job_is_running():
    return BackupJob.objects.filter(finished=False).exists()


def running_job():
    """{job, total, done, reason} of the backup running now, or {job: None}."""
    job = unfinished_job()
    if not job:
        return {"job": None}
    return {"job": job.pk, "total": job.total, "done": job.done, "reason": job.reason}


def job_progress(job_id):
    # Defer the device results until the final poll.
    job = BackupJob.objects.only("id", "total", "done", "finished").filter(pk=job_id).first()
    if not job:
        raise ApiError(404, "Not found")
    return {"total": job.total, "done": job.done, "finished": job.finished,
            "unattempted": unattempted(job.total, job.done, job.finished),
            "phase": "" if job.finished else job_phase(job.pk),
            "results": job.results if job.finished else []}


def job_phase(job_id):
    value = str(scheduling.get_setting(PHASE_KEY) or "")
    owner, _, text = value.partition("|")
    return text if owner == job_id else ""


RETRY_KIND_TEXT = {"offline": "Offline: waiting for the device to answer ping",
                   "transient": "Temporary problem (timeout, silent device or dropped session)",
                   "auth": "Login was rejected (a busy AAA server can do this): one more try"}


def retry_count():
    return devices.backup_enabled_count(scheduling.get_id_list("pending_backup_device_ids"))


def retry_queue():
    """Devices that wait for an automatic retry: why, since when, how many tries, when the next check is."""
    ids = scheduling.get_id_list("pending_backup_device_ids")
    paused = devices.backup_disabled_ids(ids)
    ids = [i for i in ids if i not in paused]
    info = scheduling.retry_info()
    tz = timezone.get_current_timezone()
    when = lambda ts: fmt_dt(datetime.fromtimestamp(float(ts), tz)) if ts else ""
    rows = []
    for d in devices.device_names(ids):
        i = info.get(str(d["id"])) or {}
        kind = i.get("kind", "offline")
        rows.append({"id": d["id"], "name": d["name"] or d["ip"], "ip": d["ip"], "kind": kind,
                     "why": RETRY_KIND_TEXT.get(kind, kind), "attempts": int(i.get("n", 0)),
                     "since": when(i.get("since")), "next": when(i.get("next")), "message": i.get("msg", "")})
    return sorted(rows, key=lambda r: (r["kind"] != "transient", r["name"].lower()))


def configured_workers():
    """Parallel SSH sessions set on the Settings page."""
    try:
        return max(1, min(int(scheduling.get_setting("workers")), settings.MAX_WORKERS))
    except (TypeError, ValueError):
        return settings.WORKERS


def job_history(limit=200):
    return {"jobs": job_rows(limit), "workers": configured_workers(), "retry_queue": retry_queue()}


def job_rows(limit):
    """Backup Jobs page: the latest runs with totals, duration and problem devices.
    Finished jobs are read from their stored summary; a running job is summarised from its live results."""
    out = []
    # full device results are only read for a running job (deferred fields load on first use)
    for job in BackupJob.objects.order_by("-created").defer("device_ids", "results")[:limit]:
        summ = job.summary if (job.finished and job.summary) else summarize(job.results)
        end = job.finished_at or (timezone.now() if not job.finished else None)
        out.append({
            "id": job.pk, "reason": job.reason, "reason_label": JOB_REASONS.get(job.reason, job.reason or "Backup"),
            "started_by": job.started_by or "System", "started": fmt_dt(job.created),
            "finished": job.finished, "finished_at": fmt_dt(job.finished_at) if job.finished_at else "",
            "duration_s": round((end - job.created).total_seconds()) if end else None,
            "total": job.total, "done": job.done, "counts": summ.get("counts", {}),
            "unattempted": summ.get("unattempted", unattempted(job.total, job.done, job.finished)),
            "avg_device_s": summ.get("avg_device_s"), "problems": summ.get("problems", []),
            "failed_ids": summ.get("failed_ids", []),
        })
    return out


# ---------- activity log ----------
def _filtered_logs(status="ALL", period="ALL", q=""):
    """Log lines filtered IN THE DATABASE, newest first. With 500-1000 devices one scheduled run alone writes
    1000 lines, so filtering only the newest rows in the browser would hide every older event."""
    rows = BackupLog.objects.all()
    status = (status or "ALL").upper()
    if status in ("SUCCESS", "UNCHANGED", "FAILED"):
        rows = rows.filter(status=status)
    period = (period or "ALL").upper()
    if period in LOG_PERIODS:
        rows = rows.filter(ts__gte=timezone.now() - timedelta(days=LOG_PERIODS[period]))
    q = (q or "").strip()[:100]
    if q:
        rows = rows.filter(Q(name__icontains=q) | Q(ip__icontains=q) | Q(message__icontains=q))
    return rows


def log_rows(status, period, q, limit):
    """Matching log lines (see _filtered_logs), newest first, as plain dicts."""
    return [{"id": r.id, "ts": fmt_dt(r.ts), "ip": r.ip, "name": r.name, "status": r.status, "message": r.message}
            for r in _filtered_logs(status, period, q)[:limit]]


def log_summary(status, period, q):
    """Counts for the Activity Logs tiles: all matching events, today's, and per result (computed in SQL)."""
    rows = _filtered_logs(status, period, q)
    # order_by(): without it the model's "-id" ordering joins the GROUP BY and every row is its own group
    by_status = dict(rows.order_by().values_list("status").annotate(n=Count("id")).values_list("status", "n"))
    start_today = timezone.make_aware(datetime.combine(timezone.localdate(), dtime.min), timezone.get_current_timezone())
    return {"total": sum(by_status.values()), "today": rows.filter(ts__gte=start_today).count(),
            "saved": by_status.get("SUCCESS", 0), "unchanged": by_status.get("UNCHANGED", 0),
            "failed": by_status.get("FAILED", 0)}


# ---------- saved versions (files on disk) ----------
def folder_owners(device_list):
    """Bulk lookup for the overview and reports. A live binding outranks historical names."""
    by_ip = {d.ip: d for d in device_list}
    owners = {}
    for device in device_list:
        for raw in (device.name, device.ip, device.ip.replace(".", "_")):
            if raw:
                key = storage.safe_name(raw).lower()
                if owners.setdefault(key, device) is not device:
                    owners[key] = None  # Two inventory names alone cannot establish ownership.
    latest = BackupLog.objects.filter(status__in=GOOD).order_by().values("name").annotate(last=Max("id"))
    for name, ip in BackupLog.objects.filter(id__in=latest.values("last")).order_by("id").values_list("name", "ip"):
        owners[name.lower()] = by_ip.get(ip)
    bound = set()
    for folder, ip in RecoveryPoint.objects.filter(device__ip=F("ip")).values_list("folder", "ip"):
        key = folder.lower()
        owners[key] = None if key in bound else by_ip.get(ip)
        bound.add(key)
    return owners


def backup_overview():
    """One summary per device folder, plus inventory devices without backups."""
    rows = storage.summaries()
    device_list = devices.backup_inventory()
    owners = folder_owners(device_list) if rows else {}
    seen_ids = set()
    for row in rows:
        device_obj = owners.get(row["name"].lower())
        row["device_id"] = device_obj.id if device_obj else None
        row["device_ip"] = device_obj.ip if device_obj else ""
        if device_obj:
            seen_ids.add(device_obj.id)
    for device_obj in device_list:
        if device_obj.id in seen_ids:
            continue
        folder_name = storage.safe_name(device_obj.name or device_obj.ip.replace(".", "_"))
        rows.append({"name": folder_name, "count": 0, "device_ip": device_obj.ip,
                     "latest": {"file": "", "name": "", "size": 0, "time": "Never"},
                     "previous": "", "device_id": device_obj.id})
    return sorted(rows, key=lambda r: (r["count"] == 0, r["name"].lower()))


def folder_versions(device):
    """Saved versions of one backup folder, newest first. A configured device without files gives []."""
    try:
        folder = storage.folder_of(device)
    except ApiError as exc:
        if exc.status == 404 and devices.find_by_name_or_ip(device):
            return []
        raise
    return [storage.file_info(f, folder) for f in reversed(storage.versions(folder))]


def device_tree(device_id):
    """The year / month / day folder tree of one configured device."""
    device_obj = devices.get_device(device_id)
    points = RecoveryPoint.objects.filter(device__ip=F("ip"))
    bound = points.filter(device_id=device_id).values_list("folder", flat=True).first()
    good = BackupLog.objects.filter(status__in=GOOD).order_by("-id")
    logged = good.filter(ip=device_obj.ip).values_list("name", flat=True).first()
    candidates = (bound, logged, device_obj.name, device_obj.ip.replace(".", "_"))
    for raw in dict.fromkeys(candidates):
        if not raw:
            continue
        folder = storage.device_folder(raw)
        if not folder.is_dir():
            continue
        if points.filter(folder__iexact=folder.name).exclude(device_id=device_id).exists():
            continue
        if raw != bound:
            owner = good.filter(name__iexact=folder.name).values_list("ip", flat=True).first()
            if owner and owner != device_obj.ip:
                continue
            if not owner and devices.owner_ip_by_name(folder.name, exclude_ip=device_obj.ip):
                continue
        return storage.tree_for_device(folder)
    # A display name (or transformed IP) is not a folder identifier.
    return {"device": None, "years": []}


def verify_version(device, filename):
    return storage.verify_snapshot(device, filename)


def version_path(device, filename):
    return storage.resolve(device, filename)


def version_bytes(device, filename):
    """Retrieve the original decrypted configuration bytes for authorized exports."""
    return storage.read_snapshot_bytes(storage.resolve(device, filename))


def version_text(device, filename, masked=False):
    """The saved configuration; masked=True hides passwords, keys and communities (non-administrators)."""
    text = storage.read_text(storage.resolve(device, filename))
    return secret_masking.mask(text) if masked else text


def version_diff(device, a, b, masked=False):
    """Unified diff of two versions of one device (both names given: the use case checks)."""
    lines_a = version_text(device, a, masked).splitlines()
    lines_b = version_text(device, b, masked).splitlines()
    return "\n".join(difflib.unified_diff(lines_a, lines_b, a, b, lineterm="", n=2)) or "(no differences)"


def all_configs(masked=False, skip=()):
    """(folder name, file info, text) of every saved configuration, device by device, newest version first;
    file info has newest=True on the newest one. A device whose name is in `skip` (a set the caller may add to
    while it reads) is not read any further: Config search stops at the newest version that matches.
    masked=True hides passwords, keys and communities first, so they cannot be searched."""
    for folder, stamp in sorted(storage.device_folders(), key=lambda f: f[0].name.lower()):
        for i, path in enumerate(reversed(storage.versions(folder, stamp))):
            if folder.name in skip:
                break
            try:
                text = storage.read_text(path)
                info = dict(storage.file_info(path, folder), newest=i == 0)
            except OSError:
                continue                              # removed while the search ran
            yield folder.name, info, secret_masking.mask(text) if masked else text


def ip_search_configs(masked=False, history=False, *, latest_first_skip=None, query=None):
    """Latest per known logged device owner, or all eligible saved versions.

    Backup folder names are hostnames; several folders can belong to the same
    device address after a rename. Use the latest successful/unchanged BackupLog
    owner evidence with one grouped query, never guess from folder name alone.
    History remains all files and only groups stable, single-owner names in retained
    successful logs; ambiguous/missing owner metadata remains unverified. This
    is logged identity evidence, not a per-file historical owner attestation.
    """
    folders=sorted(storage.device_folders(strict=True),key=lambda item:item[0].name.lower())
    owners={}
    good=BackupLog.objects.filter(status__in=GOOD).order_by()
    if history or latest_first_skip is not None:
        # Only names with a single owner in all retained successful snapshots.
        # Do not assign a known current owner to a historically ambiguous name.
        candidates=good.values("name").annotate(owner_count=Count("ip",distinct=True),owner=Max("ip")).filter(owner_count=1).values_list("name","owner")
    else:
        latest_ids=good.values("name").annotate(last=Max("id")).values("last")
        candidates=BackupLog.objects.filter(id__in=latest_ids).values_list("name","ip")
    for name,raw_ip in candidates:
        try:
            owners[name]=str(ipaddress.ip_address(raw_ip))
        except ValueError:
            continue
    groups={}
    for folder,stamp in folders:
        owner=owners.get(folder.name)
        identity=("owner:"+owner) if owner else ("folder:"+folder.name)
        groups.setdefault(identity,[]).append((folder,stamp,bool(owner)))

    def missing(folder,identity,verified,reason,file=""):
        return folder.name,{"file":file,"time":"","newest":True,"skip_reason":reason,
                            "device_identity":identity,"owner_verified":verified},None

    def metadata(folder,path,identity,verified,newest):
        return {**storage.file_info(path,folder),"newest":newest,"device_identity":identity,
                "owner_verified":verified}

    adaptive=ip_candidate_index.AdaptiveProbe() if query is not None else None

    def read(folder,path,info):
        try:
            source=storage.resolve(folder.name,info["file"])
            writer=None
            if query is not None:
                negative,writer,bypassed=adaptive.check(source,query,masked)
                if bypassed:
                    info={**info,"index_bypassed":True}
                if negative:
                    return folder.name,{**info,"index_negative":True},""
            text=storage.read_text(source)
        except (OSError,ApiError,ValueError):
            return folder.name,{**info,"skip_reason":"Unable to read or verify saved backup"},None
        if writer is not None:
            info={**info,"index_writer":writer if masked else ip_candidate_index.admin_writer(writer,text)}
        return folder.name,info,secret_masking.mask(text) if masked else text

    for identity,members in groups.items():
        if latest_first_skip is not None:
            # One cursor per alias; only read the latest content first. Advance
            # the newest-to-oldest metadata merge only if the caller observed
            # no matches in that file. All aliases of a stable owner share skip.
            heads=[]
            latest_unverified=False
            for folder,stamp,verified in members:
                try:
                    versions=iter(reversed(storage.versions(folder,stamp)))
                except OSError:
                    latest_unverified=True
                    yield missing(folder,identity,verified,"Unable to enumerate backup folder")
                    continue
                path=next(versions,None)
                if path is None:
                    latest_unverified=True
                    yield missing(folder,identity,verified,"No saved backup available")
                while path is not None:
                    try:
                        info=metadata(folder,path,identity,verified,True)
                        heads.append((folder,path,info,versions,verified))
                        break
                    except (OSError,ValueError):
                        latest_unverified=True
                        yield missing(folder,identity,verified,"Unable to inspect latest backup metadata",path.name)
                        path=next(versions,None)
                if len(members)>1:
                    yield folder.name,{"progress_only":True},None
            first=True
            while heads and identity not in latest_first_skip:
                pos=max(range(len(heads)),key=lambda i:(heads[i][2]["time"],heads[i][0].name,heads[i][2]["file"]))
                folder,path,info,versions,verified=heads.pop(pos)
                info={**info,"newest":first and not latest_unverified,"latest_unverified":latest_unverified}
                result=read(folder,path,info)
                if first and result[2] is None:
                    latest_unverified=True
                yield result
                first=False
                if identity in latest_first_skip:
                    break
                # An unreadable historical candidate makes most-recent-match
                # coverage incomplete; do not silently discard the remaining files.
                path=next(versions,None)
                while path is not None:
                    try:
                        info=metadata(folder,path,identity,verified,False)
                        heads.append((folder,path,info,versions,verified))
                        break
                    except (OSError,ValueError):
                        yield missing(folder,identity,verified,"Unable to inspect saved backup metadata",path.name)
                        path=next(versions,None)
            latest_first_skip.discard(identity)
            continue
        if history:
            for folder,stamp,verified in members:
                try:
                    versions=storage.versions(folder,stamp)
                except OSError:
                    yield missing(folder,identity,False,"Unable to enumerate backup folder")
                    continue
                for i,path in enumerate(reversed(versions)):
                    try:
                        info=metadata(folder,path,identity,verified,i==0)
                    except (OSError,ValueError):
                        yield missing(folder,identity,False,"Unable to read backup metadata",path.name)
                        continue
                    yield read(folder,path,info)
            continue
        newest=None
        for folder,stamp,verified in members:
            try:
                versions=storage.versions(folder,stamp)
                if versions:
                    path=versions[-1]
                    info=metadata(folder,path,identity,verified,True)
                    order=(info["time"],folder.name,info["file"])
                    if newest is None or order>newest[0]:
                        newest=(order,folder,path,info)
            except (OSError,ValueError):
                yield missing(folder,identity,verified,"Unable to inspect backup folder or metadata")
            if len(members)>1:
                # Count alias-folder metadata traversal toward the resumable
                # scan budget without counting this as a backup read/skip.
                yield folder.name,{"progress_only":True},None
        if newest:
            _,folder,path,info=newest
            yield read(folder,path,info)


def indexed_ip_search_configs(masked,history,query,*,latest_first_skip=None):
    return ip_search_configs(masked,history,latest_first_skip=latest_first_skip,query=query)


def zip_selected(names, every_version, masked=False):
    """(zip buffer, file count) of the chosen devices: newest file of each, or every version."""
    folders = storage.folders_of(names)
    if {folder.name for folder in folders} != set(names):
        raise ApiError(409, "A selected backup folder is unavailable. Refresh and retry the download.")
    return storage.zip_of(folders, every_version, transform=secret_masking.mask if masked else None)


def zip_all_latest(masked=False):
    return storage.zip_of((f for f, _ in storage.device_folders(strict=True)),
                          transform=secret_masking.mask if masked else None)


# ---------- reports ----------
def backup_counts_between(start, end):
    """{"SUCCESS": n, "UNCHANGED": n, "FAILED": n} for backups logged between start and end (used by
    the summary PDF); a status with no rows in the period is simply missing from the dict."""
    rows = (BackupLog.objects.filter(ts__gte=start, ts__lt=end).order_by()
            .values("status").annotate(n=Count("id")).values_list("status", "n"))
    return dict(rows)


def compliance_rows():
    """One dict per device for the compliance CSV, in inventory order: id, name, ip, device_type, last_status,
    last_run and last_message (the newest log line's message, None when it was never backed up).
    Two queries in all (newest line per address), not one per device."""
    newest_ids = BackupLog.objects.order_by().values("ip").annotate(last=Max("id")).values("last")
    latest = dict(BackupLog.objects.filter(id__in=newest_ids).values_list("ip", "message"))
    return [{"id": d.id, "name": d.name, "ip": d.ip, "device_type": d.device_type, "last_status": d.last_status,
             "last_run": d.last_run, "last_message": latest.get(d.ip)} for d in devices.devices_by_id()]


def _names_line(names, keep=5):
    """"A, B, C and 4 more" from a list of names, for a notification's one-line detail."""
    shown = ", ".join(names[:keep])
    extra = len(names) - keep
    return f"{shown} and {extra} more" if extra > 0 else shown


def notifications():
    """Problems to show in the top-bar notifications centre: devices whose last backup failed (and are not
    already waiting for an automatic retry), and the devices the self-healing retry queue is handling. Each
    item is a grouped card with a count, so a big inventory never floods the list. RADIUS problems are added
    in the view (admins only)."""
    from infrastructure.devices.models import Replacement
    quiet = devices.maintenance_ids()
    queue = [r for r in retry_queue() if r["id"] not in quiet]
    retry_ids = {r["id"] for r in queue}
    failing = [d for d in devices.failing_devices() if d["id"] not in retry_ids]
    items = []
    changed = Replacement.objects.filter(acknowledged_at=None).exclude(device_id__in=quiet)
    count = changed.count()
    if count:
        items.append({"key": "chassis-change", "severity": "warning", "icon": "backup", "count": count,
                      "title": "Device serial number changed", "page": "dashboard",
                      "detail": _names_line(list(changed.values_list("ip", flat=True)[:10]))})
    if failing:
        names = [d["name"] or d["ip"] for d in failing]
        items.append({"key": "backup-failed", "severity": "warning", "icon": "backup", "count": len(failing),
                      "title": f"{len(failing)} device{'s' if len(failing) != 1 else ''} failed the last backup",
                      "detail": _names_line(names), "page": "devices"})
    if queue:
        names = [r["name"] for r in queue]
        items.append({"key": "retry", "severity": "info", "icon": "retry", "count": len(queue),
                      "title": f"{len(queue)} device{'s' if len(queue) != 1 else ''} waiting to retry automatically",
                      "detail": _names_line(names), "page": "jobs"})
    rows, total = changes_to_review(20)
    card = change_alert.notice(total, [r["name"] or r["ip"] for r in rows])
    if card:
        items.append(card)
    return items


def alerts():
    """Current backup warnings from recent logs and the recovery queue."""
    try:
        pending_ids = [int(x) for x in json.loads(scheduling.get_setting("pending_backup_device_ids") or "[]")]
    except (TypeError, ValueError):
        pending_ids = []
    quiet = devices.maintenance_ids()
    pending = devices.device_names([pk for pk in pending_ids if pk not in quiet]) if pending_ids else []
    failed, seen = [], set()
    from infrastructure.devices.operations import maintained
    for row in BackupLog.objects.filter(status="FAILED").exclude(
            ip__in=maintained().values("ip")).order_by("-id")[:1000]:
        if row.ip in seen:
            continue
        seen.add(row.ip)
        failed.append({"ip": row.ip, "name": row.name, "ts": fmt_dt(row.ts), "message": row.message})
    return {"pending_recovery_count": len(pending), "pending_recovery": pending,
            "retry_queue": [r for r in retry_queue() if r["id"] not in quiet],
            "latest_failed_devices": failed[:100],
            "disk_warning": "Use `python manage.py system_health` for disk-space and host checks."}


# ---------- numbers for the Dashboard (monitoring) ----------
def results_per_day(days):
    """{"YYYY-MM-DD": {"ok", "same", "bad"}} for these local dates.
    Grouped in Python, not SQL: `ts__date` would group by the database session's
    time zone (UTC), not Bangladesh time. Comparing plain datetimes works on every database."""
    per_day = {d.isoformat(): {"ok": 0, "same": 0, "bad": 0} for d in days}
    key_of = {"SUCCESS": "ok", "UNCHANGED": "same", "FAILED": "bad"}
    tz = timezone.get_current_timezone()
    # Counted in the database, never read row by row (a 20,000-device inventory writes 20,000 lines a night):
    # ONE query over the indexed ts column, one filtered COUNT per local day, grouped by status.
    if not days:
        return per_day
    bounds = {d.isoformat(): (timezone.make_aware(datetime.combine(d, dtime.min), tz),
                              timezone.make_aware(datetime.combine(d + timedelta(days=1), dtime.min), tz))
              for d in days}
    first, last = min(b[0] for b in bounds.values()), max(b[1] for b in bounds.values())
    counts = {f"d{i}": Count("id", filter=Q(ts__gte=s, ts__lt=e)) for i, (s, e) in enumerate(bounds.values())}
    rows = (BackupLog.objects.filter(ts__gte=first, ts__lt=last).order_by()
            .values("status").annotate(**counts))
    for row in rows:
        key = key_of.get(row["status"])
        if key:
            for i, day in enumerate(bounds):
                per_day[day][key] += row[f"d{i}"]
    return per_day


def changes_to_review(limit=6):
    """Configuration changes nobody has reviewed yet, newest first -> ([{id, ip, name, file, previous, added,
    removed, changed_by, at}], total). ([], 0) while System Settings > Changes to review is off."""
    from infrastructure.backups.services import change_alert_on
    if not change_alert_on():
        return [], 0
    rows = ConfigChange.objects.filter(reviewed_at__isnull=True)
    return (list(rows.values("id", "ip", "name", "file", "previous", "added", "removed", "changed_by", "at")[:limit]),
            rows.count())


def recent_changes(limit=6):
    """The newest backups that saved a NEW configuration (status SUCCESS; an unchanged one is not a change),
    newest first: [{ip, name, ts}]."""
    return [{"ip": r.ip, "name": r.name, "ts": fmt_dt(r.ts)}
            for r in BackupLog.objects.filter(status="SUCCESS").order_by("-ts")[:limit]]


def recovery_points():
    """Reject points for changed addresses or reset devices."""
    from django.db.models import Exists, OuterRef
    from django.db.models.functions import Lower
    from infrastructure.devices.models import Replacement
    replaced = Replacement.objects.filter(device_id=OuterRef("device_id"), detected_at__gt=OuterRef("collected_at"))
    # Old collections may have shared a folder. Never present an ambiguous restore as verified.
    conflicts = (RecoveryPoint.objects.filter(device__ip=F("ip")).values(key=Lower("folder"))
                 .annotate(owners=Count("device_id")).filter(owners__gt=1).values("key"))
    points = (RecoveryPoint.objects.filter(~Exists(replaced), device__ip=F("ip"), device__last_run__isnull=False)
              .alias(folder_key=Lower("folder")).exclude(folder_key__in=conflicts))
    return {p["device_id"]: p for p in points.values(
        "device_id", "ip", "collected_at", "captured_at", "state", "checked_at")}


def newest_good_backups(ips=None):
    """{ip: time of that device's newest successful collection}, independent of file integrity (Dashboard collection age;
    backup on change, for the changed addresses only)."""
    rows = BackupLog.objects.filter(status__in=GOOD)
    if ips is not None:
        rows = rows.filter(ip__in=list(ips))
    return dict(rows.order_by().values("ip").annotate(last=Max("ts")).values_list("ip", "last"))


def last_failure_messages(ips):
    """{ip: message of that device's newest FAILED backup} in two indexed queries (uses (ip, id) index)."""
    ip_list = [ip for ip in dict.fromkeys(ips) if ip]
    if not ip_list:
        return {}
    newest_ids = (BackupLog.objects.filter(ip__in=ip_list, status="FAILED").exclude(message="")
                  .order_by().values("ip").annotate(last=Max("id")).values("last"))
    return dict(BackupLog.objects.filter(id__in=newest_ids).values_list("ip", "message"))


def suggest_ips(query):
    from infrastructure.backups import ip_suggestions, repositories
    return ip_suggestions.suggest(repositories,query)


def duplicate_audit(**options):
    from infrastructure.backups import duplicate_audit as audit, duplicate_port_status
    return duplicate_port_status.annotate(audit.page(**options))
