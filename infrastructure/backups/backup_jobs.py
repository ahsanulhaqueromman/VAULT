"""Backup jobs: back up many devices in parallel in a background thread, with progress in the database."""
import json
import logging
import threading
import time
import uuid
from contextlib import contextmanager
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone as dt_timezone

from django.conf import settings
from django.db import InterfaceError, OperationalError, close_old_connections, connections, transaction
from django.utils import timezone
from django.db.models import F, OuterRef, Subquery

from infrastructure.scheduling.services import put_settings, update_retry_queue
from infrastructure.scheduling.selectors import get_id_list, get_setting, retry_info
from core.netguard import batch_policy, resolve_allowed_host
from infrastructure.shared.db_locks import advisory_xact_lock

from infrastructure.backups import ssh_client
from infrastructure.backups.models import BackupJob, BackupLog, RecoveryPoint
from domain.backups.config_guard import ReductionApproval
from domain.backups.job_alert import job_alert
from domain.backups.job_summary import summarize
from domain.backups.login_guard import LoginGuard
from infrastructure.backups.selectors import PHASE_KEY as _PHASE_KEY
from infrastructure.backups.services import STOPPED_MESSAGE, backup_device, finalize_failure

logger = logging.getLogger("dbms")
_START_LOCK = threading.Lock()
# PostgreSQL advisory lock key ("VAULTJOB" in hex, fits a signed 64-bit integer): one key for "start a backup job"
_START_ADVISORY_KEY = 0x5641554C544A4F42
_PENDING_KEY = "pending_backup_device_ids"
_QUEUE_KEY = "queued_backup_device_ids"
_HEARTBEAT_KEY = "backup_job_heartbeat"      # "<job id>:<unix time>", written by the running job every few seconds
_CANCEL_KEY = "backup_job_cancel"            # id of the job an operator asked to stop
_INTERRUPT_KEY = "backup_job_interrupt"     # id of the job interrupted by service shutdown
INTERRUPTED_MESSAGE = "Backup interrupted by service shutdown. This device will wait for an automatic retry."
STALE_AFTER = timedelta(hours=24)            # hard upper limit for one job, whatever its heartbeat says
HEARTBEAT_EVERY = 15                         # seconds between two heartbeats of a running job
HEARTBEAT_STALE = timedelta(minutes=3)       # no heartbeat for this long = the process died (restart, crash, power cut)
TICK = 2                                     # seconds; how often a running job looks for "Stop backup" and writes its heartbeat


def _last_seen(job):
    """When the job last proved it is alive: its newest heartbeat, or its creation time before the first one."""
    job_id, _, stamp = str(get_setting(_HEARTBEAT_KEY) or "").partition(":")
    if job_id == job.pk:
        try:
            return max(job.created, datetime.fromtimestamp(float(stamp), tz=dt_timezone.utc))
        except (ValueError, OverflowError, OSError):
            pass
    return job.created


def _beat(job_id):
    """Heartbeat of a running job. A failed write must never stop the backup itself."""
    try:
        put_settings({_HEARTBEAT_KEY: f"{job_id}:{time.time():.0f}"})
    except Exception:
        logger.warning("Job %s heartbeat write failed", job_id, exc_info=True)


def _stop_reason(job_id):
    """An explicit Stop always takes precedence over a service shutdown."""
    try:
        if get_setting(_CANCEL_KEY) == job_id:
            return "cancelled"
        if get_setting(_INTERRUPT_KEY) == job_id:
            return "interrupted"
    except Exception:
        pass
    return ""


def _restore_completed_results(job, results, intended):
    """A process can die after publishing a successful collection but before flushing job progress.

    RecoveryPoint is bound atomically to the successful BackupLog, with device identity and collection
    time. A collection since this job began is definitive evidence that this device no longer needs
    recovery. One job is active at a time; do not infer success from status or older backup files.
    """
    rows = list(results)
    present = {int(row["device_id"]): i for i, row in enumerate(rows)
               if isinstance(row, dict) and str(row.get("device_id", "")).isdigit()}
    good = {device_id for device_id, i in present.items()
            if rows[i].get("status") in ("SUCCESS", "UNCHANGED")}
    missing = {int(i) for i in intended if str(i).isdigit()} - good
    if not missing:
        return rows
    logs = BackupLog.objects.filter(ip=OuterRef("ip"), ts=OuterRef("collected_at"),
                                    status__in=("SUCCESS", "UNCHANGED")).order_by("-id")
    points = (RecoveryPoint.objects.filter(device_id__in=missing, device__ip=F("ip"),
                                          collected_at__gte=job.created)
              .annotate(result_status=Subquery(logs.values("status")[:1]))
              .values("device_id", "ip", "device__name", "file", "result_status"))
    for point in points.order_by("device_id"):
        device_id = point["device_id"]
        row = {"device_id": device_id, "ip": point["ip"],
               "hostname": point["device__name"] or point["ip"],
               "status": point["result_status"] or "SUCCESS", "file": point["file"],
               "message": "Successful collection recovered from its durable snapshot reference."}
        if device_id in present:
            rows[present[device_id]] = row
        else:
            rows.append(row)
    return rows


def _finish_job(job_id, results=None, intended=None, *, cancelled=False, interrupted=False, stale=False, force=False):
    """Commit completion and its retry bookkeeping together, once per job.

    A queue write or database commit failure leaves the job unfinished. Its next recovery
    pass can retry safely. The row lock also serializes a normal worker finishing at the
    same time as a stale-job cleaner in another process.
    """
    with transaction.atomic():
        job = BackupJob.objects.select_for_update().filter(pk=job_id, finished=False).first()
        if job is None:
            return None
        now = timezone.now()
        if stale and not (force or now - job.created > STALE_AFTER or now - _last_seen(job) > HEARTBEAT_STALE):
            return None
        if results is None:
            results = job.results if isinstance(job.results, list) else []
        if intended is None:
            intended = [int(value) for value in (job.device_ids or []) if str(value).isdigit()]
        stop_requested = get_setting(_CANCEL_KEY) == job.pk
        interrupt_requested = get_setting(_INTERRUPT_KEY) == job.pk
        operator_stopped = cancelled or stop_requested
        service_interrupted = not operator_stopped and (interrupted or interrupt_requested)
        if stale or service_interrupted or operator_stopped:
            results = _restore_completed_results(job, results, intended)
        before = _offline_ids() if not stale else None
        waiting = update_retry_queue(results, intended=intended, cancelled=operator_stopped,
                                     interrupted=service_interrupted)
        BackupJob.objects.filter(pk=job.pk, finished=False).update(
            finished=True, finished_at=now, done=len(results), results=results,
            summary=summarize(results, total=job.total))
        if stale:
            # Signal any surviving old coordinator only when its queue recovery commits.
            put_settings({_CANCEL_KEY: job.pk})
        elif stop_requested:
            put_settings({_CANCEL_KEY: ""})
        if interrupt_requested:
            put_settings({_INTERRUPT_KEY: ""})
        phase = str(get_setting(_PHASE_KEY) or "")
        if phase.partition("|")[0] == job.pk:
            put_settings({_PHASE_KEY: ""})
        return before, waiting


def close_stale_jobs(force=False):
    """Close crash-interrupted jobs only after their failed/unattempted devices are queued.

    A job with no heartbeat for HEARTBEAT_STALE is considered dead. If recovery cannot
    commit, the unfinished job remains eligible for the next scheduler tick. No device
    commands are sent here.
    """
    now = timezone.now()
    # Heartbeat checks run on every status poll. Only load the JSON workload during recovery.
    active = BackupJob.objects.filter(finished=False).only("id", "created", "done", "total")
    stale = [job for job in active
             if force or now - job.created > STALE_AFTER or now - _last_seen(job) > HEARTBEAT_STALE]
    for job in stale:
        try:
            completed = _finish_job(job.pk, stale=True, force=force)
        except Exception:
            logger.exception("Could not recover backup job %s; left unfinished for the next recovery", job.pk)
            continue
        if completed is not None:
            logger.warning("Recovered backup job %s: no sign of life (%s of %s devices done)", job.pk, job.done, job.total)


def job_running():
    """True while a recent backup job is still working (one job at a time)."""
    close_stale_jobs()
    return BackupJob.objects.filter(finished=False).exists()


def running_job():
    """{job, total, done, reason} of the backup running now; jobs that died are closed first."""
    from infrastructure.backups import selectors
    close_stale_jobs()
    return selectors.running_job()


@transaction.atomic
def cancel_job():
    """Ask the running job to stop; returns its id, or None when nothing is running.

    Devices that have not started are skipped. SSH sessions that are already open finish on their own.
    A job whose process is gone (no heartbeat for three beats) is closed immediately.
    """
    # Lock the requested job before any stale recovery can treat this stop as a crash.
    job = (BackupJob.objects.select_for_update().filter(finished=False)
           .only("id", "created").order_by("-created").first())
    if job is None:
        return None
    if timezone.now() - _last_seen(job) > timedelta(seconds=HEARTBEAT_EVERY * 3):
        _finish_job(job.pk, cancelled=True, stale=True, force=True)
    else:
        put_settings({_CANCEL_KEY: job.pk})
    return job.pk


@transaction.atomic
def interrupt_job():
    """Persist service shutdown separately from an operator Stop.

    If the process dies before it flushes final rows, stale recovery sees this marker and retains
    cancelled/unattempted devices. Never override a deliberate operator stop.
    """
    job = (BackupJob.objects.select_for_update().filter(finished=False)
           .only("id", "created").order_by("-created").first())
    if job is None:
        return None
    if get_setting(_CANCEL_KEY) != job.pk:
        put_settings({_INTERRUPT_KEY: job.pk})
    return job.pk


@contextmanager
def _start_guard():
    """Only one "is a backup running? then start one" at a time, in this process AND across processes.

    The threading lock covers the supported setup (one `manage.py serve` process). With several processes
    (gunicorn workers plus `manage.py run_background`) each has its own lock, so two could both see "no job"
    and start two jobs at once. A PostgreSQL transaction-level advisory lock is held until the new job row is
    committed, so the other process waits and then sees it."""
    with _START_LOCK, advisory_xact_lock(_START_ADVISORY_KEY):
        yield


def drop_queued_ids(ids):
    """Remove deleted devices from the inventory backup queue under the start guard."""
    remove = {int(i) for i in ids}
    if not remove:
        return
    with _start_guard():
        remaining = [i for i in get_id_list(_QUEUE_KEY) if i not in remove]
        put_settings({_QUEUE_KEY: json.dumps(remaining)})


def start_job(devices, reason="", started_by="", *, confirmed_address=None):
    """Start one backup job; returns its id, or None when another job is still running."""
    devices = [d for d in devices if getattr(d, "backup_enabled", True)]
    if not devices:
        return None
    if confirmed_address is not None and (
        reason != "manual-reduced" or len(devices) != 1 or devices[0].ip != confirmed_address or not started_by
    ):
        from core.exceptions import ApiError
        raise ApiError(400, "Confirm the current address of exactly one selected device")
    with _start_guard():
        from infrastructure.devices.queries import backup_disabled_ids
        paused = backup_disabled_ids([d.id for d in devices])
        devices = [d for d in devices if d.id not in paused]
        if not devices:
            return None
        if reason in ("device-added", "device-edited", "device-replaced"):
            # Repeated saves during one job need only one backup of the latest settings.
            if job_running():
                queued = list(dict.fromkeys([*get_id_list(_QUEUE_KEY), *[d.id for d in devices]]))
                put_settings({_QUEUE_KEY: json.dumps(queued)})
                return "queued"
        elif job_running():
            return None
        if reason == "device-added-queue":
            # A save can race the scheduler between reading the queue and taking this lock.
            from infrastructure.devices import queries
            waiting = set(get_id_list(_QUEUE_KEY))
            devices = [d for d in queries.devices_with_pks([d.id for d in devices if d.id in waiting]) if d.backup_enabled]
            if not devices:
                return None
        if reason == "scheduled":
            # A competing scheduler can have finished while this caller waited for the start lock.
            from infrastructure.scheduling.services import is_due
            from infrastructure.scheduling.selectors import all_settings
            if not is_due(all_settings()):
                return None
        elif reason == "initial-rollout" and get_setting("initial_backup_pending") != "1":
            return None
        job = BackupJob.objects.create(id=uuid.uuid4().hex[:8], total=len(devices),
                                       device_ids=[int(d.id) for d in devices], reason=str(reason)[:40],
                                       started_by=str(started_by or "")[:150])
        # The schedule and intended workload are one transaction: a crash immediately after
        # dispatch must recover missing devices, not start the whole fleet again.
        if reason in ("scheduled", "initial-rollout"):
            marks = {"sched_last": str(job.created.timestamp())}
            if reason == "initial-rollout":
                marks["initial_backup_pending"] = "0"
            put_settings(marks)
        if confirmed_address is not None:
            from infrastructure.audit.models import AuditEvent
            AuditEvent.objects.create(username=started_by, action="backup.shrink_approved", target=confirmed_address,
                                      detail=f"device_id={devices[0].id} job_id={job.pk} one manual collection")
        if reason in ("device-added-queue", "device-edited", "device-replaced"):
            started = {int(d.id) for d in devices}
            queued = get_id_list(_QUEUE_KEY)
            remaining = [i for i in queued if i not in started]
            if remaining != queued:
                put_settings({_QUEUE_KEY: json.dumps(remaining)})
        _beat(job.pk)
        # Backup Jobs page: keep the last 200 jobs. Only the newest 20 keep every device result; older ones
        # keep their summary (counts, time, failed devices), which is all the page shows.
        recent = list(BackupJob.objects.order_by("-created").values_list("pk", flat=True)[:250])
        BackupJob.objects.filter(pk__in=recent[200:]).delete()
        BackupJob.objects.filter(pk__in=recent[20:200], finished=True).update(results=[])
    approval = ReductionApproval(job.pk, started_by, devices[0].id, confirmed_address) if confirmed_address else None
    threading.Thread(target=run_job, args=(job.pk, devices, reason), kwargs={"approval": approval},
                     daemon=True, name=f"backup-job-{job.pk}").start()
    return job.pk


def _backup_task(device, reason, preflight=None, abort=None, close_connections=True):
    if abort is not None and abort.is_set():          # queued but never started before Stop backup
        return {"device_id": device.id, "ip": device.ip, "hostname": getattr(device, "name", "") or device.ip,
                "status": "CANCELLED", "message": STOPPED_MESSAGE}
    began = time.monotonic()
    try:
        # First pass of a job: a retryable failure is not written to the database yet (see JobControl).
        defer = bool(getattr(abort, "defer_retryable", False))
        result = (backup_device(device, reason, preflight=preflight, abort=abort, defer_retryable=True) if defer
                  else backup_device(device, reason, preflight=preflight, abort=abort))
        # Normalize missing identifiers/status so recovery bookkeeping remains reliable.
        if not isinstance(result, dict):
            result = {"status": "FAILED", "message": "Backup returned an invalid result"}
        result["secs"] = round(time.monotonic() - began, 1)      # Backup Jobs page + capacity planner
        result.setdefault("device_id", device.id)
        result.setdefault("ip", device.ip)
        result.setdefault("hostname", getattr(device, "name", "") or device.ip)
        result.setdefault("status", "FAILED")
        return result
    except Exception as exc:
        # A single unexpected device/driver exception must not abort the entire batch.
        logger.exception("Backup task failed for device %s", device.id)
        return {"device_id": device.id, "ip": device.ip,
                "hostname": getattr(device, "name", "") or device.ip,
                "status": "FAILED", "message": f"Backup task error: {type(exc).__name__}"}
    finally:
        if close_connections:
            connections.close_all()           # worker threads close their own database connections


def _update_job(job_id, **fields):
    """Write job progress; survive a dropped database connection (long jobs outlive idle timeouts)."""
    for attempt in range(3):
        try:
            close_old_connections()
            # A late progress write must not reopen or alter a recovered job.
            return bool(BackupJob.objects.filter(pk=job_id, finished=False).update(**fields))
        except (OperationalError, InterfaceError):
            logger.warning("Job %s progress write failed (attempt %s/3); reconnecting",
                                              job_id, attempt + 1, exc_info=True)
            connections.close_all()
            time.sleep(2)
    return False


def _preflight_task(device, policy=None):
    """Resolve + ping ONE device (runs in the ping pool, so the SSH pool never waits for it)."""
    from infrastructure.monitoring.services import ping_host      # looked up at call time (tests patch it there)
    try:
        target = resolve_allowed_host(device.ip, policy=policy)
        return {"approved_ip": target, "ping": ping_host(target) if target else {"up": False, "ms": None}}
    except Exception:
        return {"approved_ip": None, "ping": {"up": False, "ms": None}}
    finally:
        connections.close_all()


def _unfinished_row(device, status, message):
    return {"device_id": device.id, "ip": device.ip, "hostname": getattr(device, "name", "") or device.ip,
            "status": status, "message": message}


class JobControl(threading.Event):
    """Set when the job stops early (late answers are then discarded). `defer_retryable` is True during the
    first pass: a temporary failure is then kept out of the database until the second try decides.
    `login_guard` limits rejected logins per username in this job (domain/backups/login_guard.py);
    `shrink_approval` is scoped to the approved device in the first pass only."""
    defer_retryable = False
    login_guard = None
    shrink_approval = None
    job_id = None


def _finalize_deferred(results, devices, reason, job_id=None):
    """Write the failures that were held back for the second pass but are final now (no second try ran, it was
    stopped, or it failed too). Nothing about a device reaches the database before its outcome is final.
    Keeps the job's heartbeat going: thousands of failures take a while, and close_stale_jobs must not take the
    job for dead meanwhile."""
    by_id = {int(d.id): d for d in devices}
    last_beat = time.monotonic()
    for row in results:
        if isinstance(row, dict) and row.pop("deferred", False) and str(row.get("device_id", "")).isdigit():
            device = by_id.get(int(row["device_id"]))
            if device is not None:
                finalize_failure(device, row.get("name") or device.ip, row.get("message", ""), job_id=job_id)
            if job_id and time.monotonic() - last_beat > HEARTBEAT_EVERY:
                _beat(job_id)
                last_beat = time.monotonic()


def _mark_blocked_logins(results, devices, guard):
    """Login failures of a username this job stopped using become "permanent": the retry queue must not try that
    username again in 15 minutes (a person has to fix the saved password first)."""
    if guard is None:
        return
    by_id = {int(d.id): d for d in devices}
    for row in results:
        if not (isinstance(row, dict) and row.get("status") == "FAILED" and row.get("failure") == "auth"
                and str(row.get("device_id", "")).isdigit()):
            continue
        device = by_id.get(int(row["device_id"]))
        if device is not None and guard.blocked(device.username):
            row["failure"] = "permanent"
            row["message"] = (f"Login failed: the device rejected the username or password. VAULT stopped using the "
                              f"user '{device.username}' in this job after {guard.limit} rejected logins, so it is not "
                              "retried automatically (that would lock the account on the AAA / RADIUS server). "
                              "Check the saved username and password, then back up again. Nothing was saved.")


def send_job_alert(job_id, reason, results, offline_before, still_waiting):
    """ONE Telegram / email alert for the whole job (domain/backups/job_alert.py), never one per device."""
    from infrastructure.devices.operations import muted_ids
    quiet = {str(i) for i in muted_ids()}
    results = [r for r in results if str(r.get("device_id")) not in quiet]
    alert = job_alert(job_id, reason, results, offline_before, still_waiting, settings.RETRY_MAX_DAYS,
                      timezone.localtime().strftime("%Y-%m-%d %H:%M"))
    if alert:
        from core.alerts import send_alert
        send_alert(alert["title"], alert["body"])


def _offline_ids():
    """Devices already waiting in the retry queue because they were offline."""
    return {int(k) for k, v in retry_info().items() if str(k).isdigit() and isinstance(v, dict)
            and v.get("kind") == "offline"}


def _set_phase(job_id, text=""):
    """What a running job is doing beyond plain progress (e.g. its second pass), shown in the job chip."""
    try:
        put_settings({_PHASE_KEY: f"{job_id}|{text}" if text else ""})
    except Exception:
        logger.warning("Could not write the phase of job %s", job_id, exc_info=True)


def _run_pass(job_id, batch, reason, workers, ping_workers, force, record, stall_limit, abort):
    """One pass over `batch`; every device's result goes to record(result, device).

    Pipeline: every device is resolved and pinged in a small ping pool; as soon as ONE device answers its SSH
    backup is queued on the SSH pool, so a big run starts at once. Offline devices are recorded without ever
    using an SSH worker. Explicit "Force SSH" skips the ping step.
    Returns "" (done), "cancelled" (operator Stop), "interrupted" (service shutdown) or "stalled".
    The remaining sessions are recorded and the pass stops waiting for them."""
    if stopped := _stop_reason(job_id):
        return stopped
    policy = None if force else batch_policy(device.ip for device in batch)
    ssh_pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dbms-ssh")
    pre_pool = ThreadPoolExecutor(max_workers=ping_workers, thread_name_prefix="dbms-pre")
    stopped = ""
    try:
        pending = {}                     # future -> ("pre" | "ssh", device)
        for device in batch:
            if force:
                pending[ssh_pool.submit(_backup_task, device, reason, None, abort)] = ("ssh", device)
            else:
                pending[pre_pool.submit(_preflight_task, device, policy)] = ("pre", device)

        last_progress = last_beat = last_stop_check = time.monotonic()
        while pending:
            finished, _ = wait(list(pending), timeout=TICK, return_when=FIRST_COMPLETED)
            now = time.monotonic()
            if now - last_beat >= HEARTBEAT_EVERY:
                last_beat = now
                _beat(job_id)
            if finished:
                last_progress = now
            elif now - last_progress > stall_limit:
                stopped = "stalled"
                break
            for future in finished:
                kind, device = pending.pop(future)
                try:
                    value = future.result()
                except Exception as exc:
                    # Defensive boundary: one future must never terminate the batch.
                    value = ({"approved_ip": None, "ping": {"up": False, "ms": None}} if kind == "pre" else
                             {"device_id": device.id, "ip": device.ip,
                              "hostname": getattr(device, "name", "") or device.ip,
                              "status": "FAILED", "message": f"Worker error: {type(exc).__name__}",
                              "failure": "transient"})
                if kind == "pre":
                    # The worker records a failed preflight or performs the SSH backup.
                    pending[ssh_pool.submit(_backup_task, device, reason, value, abort)] = ("ssh", device)
                else:
                    record(value, device)
                if time.monotonic() - last_beat >= HEARTBEAT_EVERY:
                    last_beat = time.monotonic()
                    _beat(job_id)
            if now - last_stop_check >= TICK:      # at most one small query every TICK seconds
                last_stop_check = now
                if stopped := _stop_reason(job_id):
                    break

        if stopped:
            abort.set()                  # before anything else: late answers must not be saved
            logger.warning("Backup job %s %s with %s device(s) unfinished", job_id, stopped, len(pending))
            for future, (kind, device) in list(pending.items()):
                future.cancel()
                record(_unfinished_row(device, "CANCELLED", INTERRUPTED_MESSAGE if stopped == "interrupted"
                                       else STOPPED_MESSAGE) if stopped in ("cancelled", "interrupted") else
                       dict(_unfinished_row(device, "FAILED", f"The device's backup session gave no answer for "
                                            f"{stall_limit // 60} minutes, so the job stopped waiting. Nothing was "
                                            "saved and the device record was not changed."), failure="transient"),
                       device)
    finally:
        # Normal end: every worker has finished. Stopped early: do not wait for hung sessions.
        ssh_pool.shutdown(wait=not stopped, cancel_futures=bool(stopped))
        pre_pool.shutdown(wait=not stopped, cancel_futures=bool(stopped))
    return stopped


def _second_pass(job_id, results, devices, reason, workers, ping_workers, force, stall_limit, abort):
    """Try again, in the same job, the devices whose failure was temporary (timeout, silence, dropped session,
    login rejected by a busy AAA server): after a cool-down, with few parallel sessions and widely spaced logins.
    A device that now succeeds replaces its failed row. Returns "" or a stop reason."""
    if not settings.RETRY_PASS:
        return ""
    by_id = {int(d.id): d for d in devices}
    guard = getattr(abort, "login_guard", None)

    def blocked(row):                                   # this job no longer logs in with that username
        device = by_id.get(int(row["device_id"]))
        return (row.get("failure") == "auth" and guard is not None and device is not None
                and guard.blocked(device.username))

    retry_ids = [int(row["device_id"]) for row in results
                 if isinstance(row, dict) and row.get("status") == "FAILED"
                 and row.get("failure") in ("transient", "auth") and str(row.get("device_id", "")).isdigit()
                 and not blocked(row)]
    batch = [by_id[i] for i in dict.fromkeys(retry_ids) if i in by_id]
    if not batch:
        return ""
    n = len(batch)
    cooldown = int(settings.RETRY_COOLDOWN)
    _set_phase(job_id, f"Retrying {n} device{'s' if n != 1 else ''} that failed, in {cooldown} s")
    logger.info("Backup job %s: second pass for %s device(s) after %s s", job_id, n, cooldown)
    end = time.monotonic() + cooldown
    while time.monotonic() < end:                       # cool-down; Stop backup still works
        if stopped := _stop_reason(job_id):
            return stopped
        _beat(job_id)
        time.sleep(max(0.0, min(TICK, end - time.monotonic())))
    _set_phase(job_id, f"Retrying {n} device{'s' if n != 1 else ''} that failed")
    index = {int(row["device_id"]): i for i, row in enumerate(results)
             if isinstance(row, dict) and str(row.get("device_id", "")).isdigit()}
    # each progress write stores the whole result list (20,000 rows for a big inventory), so write it about
    # 25 times in this pass, not once per retried device
    flush_every, tried = max(1, n // 25), [0]

    def replace(result, device):
        if result.get("status") == "CANCELLED":         # stopped during the second pass: keep the first result
            return
        result["retried"] = True
        if result.get("status") in ("SUCCESS", "UNCHANGED"):
            result["message"] = ("Succeeded on the automatic second try. " + str(result.get("message") or "")).strip()
        i = index.get(int(device.id))
        if i is None:
            results.append(result)
        else:
            results[i] = result
        tried[0] += 1
        if tried[0] % flush_every == 0 or tried[0] == n:
            _update_job(job_id, done=len(results), results=list(results))

    with ssh_client.LOGIN_PACER.spacing(3.0):
        return _run_pass(job_id, batch, reason, max(1, min(int(settings.RETRY_PASS_WORKERS), workers)),
                         ping_workers, force, replace, stall_limit, abort)


def run_job(job_id, devices, reason="", *, approval=None):
    """Run one backup job: a first pass over every device, then a second pass for the temporary failures.

    Large inventories: bounded SSH concurrency, a separate ping pool and batched progress writes.
    The job can always end: it writes a heartbeat while it works, stops when an operator presses
    "Stop backup", and gives up on devices whose SSH session hangs past every timeout.
    Afterwards the retry queue is updated (offline and temporarily failed devices are tried again later).
    """
    results = []
    stopped = ""
    abort = None
    try:
        try:
            configured_workers = int(get_setting("workers"))
        except (TypeError, ValueError):
            configured_workers = int(getattr(settings, "WORKERS", 10))
        # Hard safety cap: do not let a stale/tampered setting open hundreds of SSH sessions.
        safe_workers = max(1, min(configured_workers, int(getattr(settings, "MAX_WORKERS", 50))))
        ping_workers = max(1, min(max(int(getattr(settings, "PING_WORKERS", 20)), -(-len(devices) // 16)), 64))
        flush_every = max(1, min(int(getattr(settings, "JOB_PROGRESS_BATCH", 5)), 25))
        # Large runs (500-1000 devices): about 50 progress writes per job instead of one every 5 devices,
        # because each write stores the whole (growing) result list.
        flush_every = max(flush_every, len(devices) // 50)
        force = reason == "manual-force"
        # One device needs at most: a login (second try with double time) + its command (ceiling).
        # Only when NO device at all finishes for this long are the remaining sessions considered hung.
        ssh_timeout = int(getattr(settings, "SSH_TIMEOUT", 30))
        stall_limit = 3 * ssh_timeout + int(getattr(settings, "COMMAND_TIMEOUT", 3600)) + 120

        def add_result(result, device):
            results.append(result)
            if len(results) % flush_every == 0 or len(results) == len(devices):
                _update_job(job_id, done=len(results), results=list(results))

        # Set when the job stops early. SSH sessions that are still open cannot be killed, but a session
        # that answers after this point discards what it read: no file and no database change.
        abort = JobControl()
        abort.job_id = job_id
        abort.defer_retryable = bool(settings.RETRY_PASS)
        abort.login_guard = LoginGuard(settings.AUTH_REJECT_LIMIT)
        abort.shrink_approval = approval
        stopped = _run_pass(job_id, devices, reason, safe_workers, ping_workers, force, add_result,
                            stall_limit, abort)
        abort.shrink_approval = None          # no implicit approval on retry
        abort.defer_retryable = False         # the second pass is final for every device it tries
        if not stopped:
            stopped = _second_pass(job_id, results, devices, reason, safe_workers, ping_workers, force,
                                   stall_limit, abort)

    except Exception:
        logger.exception("Backup job %s coordinator failed", job_id)
        raise
    finally:
        try:
            _mark_blocked_logins(results, devices, getattr(abort, "login_guard", None))
        except Exception:
            logger.exception("Could not mark the blocked logins of job %s", job_id)
        try:
            _beat(job_id)
            _finalize_deferred(results, devices, reason, job_id)
        except Exception:
            logger.exception("Could not write the held-back failures of job %s", job_id)
        # Save final progress independently so the stale cleaner sees every completed device
        # even if the atomic completion + retry-queue transaction fails.
        try:
            _beat(job_id)
            _update_job(job_id, done=len(results), results=list(results))
        except Exception:
            logger.exception("Could not persist final progress of job %s", job_id)
        completed = None
        for attempt in range(2):
            try:
                completed = _finish_job(job_id, results, [d.id for d in devices],
                                        cancelled=stopped == "cancelled", interrupted=stopped == "interrupted")
                break                       # None means another recovery already finished it.
            except Exception:
                logger.exception("Job %s completion/retry-queue transaction failed (attempt %s/2)", job_id, attempt + 1)
                connections.close_all()
                if attempt == 0:
                    time.sleep(2)
        if completed is not None:
            offline_before, still_waiting = completed
            try:
                send_job_alert(job_id, reason, results, offline_before, still_waiting)
            except Exception:
                logger.warning("Could not send the alert of job %s", job_id, exc_info=True)
        # A failed transaction deliberately leaves the job unfinished for the stale cleaner.
        connections.close_all()
