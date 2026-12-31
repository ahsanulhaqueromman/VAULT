"""Scheduling - rules: the Settings form, when the automatic backup is due, when it runs next, how long logs
are kept, and how failed devices are retried. Pure Python: every clock and limit comes in as an argument."""
import calendar
import re
from datetime import datetime, timedelta

from domain.shared.errors import ValidationError

DEFAULTS = {"workers": None, "sched_on": "0", "sched_mode": "semimonthly", "sched_every": "60",
            "sched_at": "02:00", "sched_days": "1,15", "sched_catchup": "1", "sched_last": "0",
            "log_retention_months": "0",
            # backup on configuration change: the switch, when it was turned on, and its newest run (time, devices)
            "change_backup": "0", "change_backup_since": "0", "change_backup_last": "0", "change_backup_last_count": "0",
            # power supply, fan, temperature and CPU alarms read from the devices' syslog
            "hardware_alarms": "1",
            # power supply / fan / temperature alarms ring in the browser (popup and sound) until silenced
            "alarm_sound": "1",
            # device logins that did not go through RADIUS (a local account): domain/commandlog/break_glass.py
            "break_glass": "1",
            # a backup that saved a changed configuration waits for someone to review it: domain/backups/change_alert.py
            "change_alert": "1",
            # offline devices in the bell and browser toast/sound on down/recovery
            "device_down_alert": "1",
            "device_down_sound": "1",
            # periodic SNMPv2c inventory/uptime poll, reboot & PSU/CPU health alerts
            "snmp_poll_on": "0",
            "snmp_poll_minutes": "30",
            "snmp_reboot_alert": "1",
            "snmp_health_alert": "1",
            "snmp_cpu_threshold": "80"}
MODES = ("interval", "daily", "days", "semimonthly")   # every N minutes / every day at HH:MM / every N days / days 1,15
LOG_RETENTION_CHOICES = ("0", "12", "24", "48")         # months; "0" = keep logs forever
SNMP_POLL_CHOICES = ("15", "30", "60", "180", "360")    # minutes between periodic SNMPv2c sweeps
# retry back-off per failure kind (docs/architecture/BACKUP_RELIABILITY.md)
# backup on configuration change (Session Log): every change is backed up within CHANGE_DEADLINE_S
CHANGE_SAVED_QUIET_S = 120      # 2 minutes after a save (save / write memory / commit): the engineer is done
CHANGE_QUIET_S = 600            # 10 minutes without a change: done, though nothing was saved (or the device saves
                                # on its own, or does not report its saves)
CHANGE_DEADLINE_S = 1200        # 20 minutes after the first change not backed up yet: backed up even mid-work
CHANGE_RETRY_S = 1800           # a device whose change backup did not succeed is tried again after this long
CHANGE_LOOKBACK_S = 24 * 3600   # changes older than this are left to the scheduled backup
CHANGE_TRIED_KEY = "change_backup_tried"   # setting: {ip: time of its last change backup}, keeps a failing device from looping
CHANGE_MAX_DEVICES = 50         # devices in one change-backup job; the rest go in the next one
RETRY_BACKOFF = {"transient": (600, 1800, 7200),     # 10 min, 30 min, 2 h, then give up
                 "auth": (900,)}                       # once after 15 min: never a loop that could lock the account


# ---------- the Settings form ----------
def clean_settings(data, current, max_workers):
    """Validate the Settings form -> text values ready to store. `current` holds the stored values (used when a
    field is missing). Raises ValidationError with a message for the person."""
    out = {}
    raw_workers = data.get("workers", current.get("workers"))
    if isinstance(raw_workers, bool):
        raise ValidationError("Parallel sessions must be a number", field="workers")
    try:
        workers = int(raw_workers)
    except (TypeError, ValueError):
        raise ValidationError("Parallel sessions must be a number", field="workers")
    if not 1 <= workers <= max_workers:
        raise ValidationError(f"Parallel sessions must be between 1 and {max_workers} "
                              "(start with 10 on an 8 GB RAM PC)", field="workers")
    out["workers"] = str(workers)
    out["sched_on"] = "1" if str(data.get("sched_on", "0")) in ("1", "true", "True", "on") else "0"
    out["sched_mode"] = data.get("sched_mode") if data.get("sched_mode") in MODES else "interval"
    saved_every = current.get("sched_every", DEFAULTS["sched_every"])
    raw_every = data.get("sched_every", saved_every)
    # Older forms also submit an emptied interval after switching to a calendar schedule.
    if out["sched_mode"] in ("daily", "semimonthly") and raw_every in ("", None):
        raw_every = saved_every
    if isinstance(raw_every, bool):
        raise ValidationError("Schedule interval must be a whole number", field="sched_every")
    try:
        every = int(raw_every)
    except (TypeError, ValueError):
        raise ValidationError("Schedule interval must be a whole number", field="sched_every")
    if out["sched_mode"] == "days":
        if not 1 <= every <= 3650:
            raise ValidationError("Schedule interval must be between 1 and 3650 days", field="sched_every")
    elif out["sched_mode"] == "interval":
        if not 5 <= every <= 10080:
            raise ValidationError("Schedule interval must be between 5 and 10080 minutes", field="sched_every")
    elif not 1 <= every <= 10080:
        every = int(DEFAULTS["sched_every"])
    out["sched_every"] = str(every)
    at = data.get("sched_at") or "02:00"
    if not isinstance(at, str) or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        raise ValidationError("Daily time must be in HH:MM format, for example 02:00", field="sched_at")
    out["sched_at"] = at
    saved_days = current.get("sched_days", DEFAULTS["sched_days"])
    raw_days = str(data.get("sched_days", saved_days)).strip()
    if not raw_days and out["sched_mode"] != "semimonthly":
        raw_days = saved_days
    try:
        days = sorted({int(x.strip()) for x in raw_days.split(",") if x.strip()})
    except ValueError:
        raise ValidationError("Backup days must be comma-separated numbers, e.g. 1,15", field="sched_days")
    if not days or any(day < 1 or day > 31 for day in days):
        raise ValidationError("Choose one or more backup days from 1 to 31", field="sched_days")
    out["sched_days"] = ",".join(map(str, days))
    out["sched_catchup"] = "1" if str(data.get("sched_catchup", "0")) in ("1", "true", "True", "on") else "0"
    months = str(data.get("log_retention_months", current.get("log_retention_months", "0")))
    if months not in LOG_RETENTION_CHOICES:
        raise ValidationError("Choose how long to keep logs and backup files: forever, 12, 24 or 48 months", field="log_retention_months")
    out["log_retention_months"] = months
    out["change_backup"] = "1" if str(data.get("change_backup", current.get("change_backup", "0"))) in (
        "1", "true", "True", "on") else "0"
    out["hardware_alarms"] = "1" if str(data.get("hardware_alarms", current.get("hardware_alarms", "1"))) in (
        "1", "true", "True", "on") else "0"
    out["alarm_sound"] = "1" if str(data.get("alarm_sound", current.get("alarm_sound", "1"))) in (
        "1", "true", "True", "on") else "0"
    out["break_glass"] = "1" if str(data.get("break_glass", current.get("break_glass", "1"))) in (
        "1", "true", "True", "on") else "0"
    out["change_alert"] = "1" if str(data.get("change_alert", current.get("change_alert", "1"))) in (
        "1", "true", "True", "on") else "0"
    out["device_down_alert"] = "1" if str(data.get("device_down_alert", current.get("device_down_alert", "1"))) in (
        "1", "true", "True", "on") else "0"
    out["device_down_sound"] = "1" if str(data.get("device_down_sound", current.get("device_down_sound", "1"))) in (
        "1", "true", "True", "on") else "0"
    out["snmp_poll_on"] = "1" if str(data.get("snmp_poll_on", current.get("snmp_poll_on", "0"))) in (
        "1", "true", "True", "on") else "0"
    snmp_min = str(data.get("snmp_poll_minutes", current.get("snmp_poll_minutes", "30")))
    if snmp_min not in SNMP_POLL_CHOICES:
        raise ValidationError("Choose an SNMP polling interval (15, 30, 60, 180 or 360 minutes)", field="snmp_poll_minutes")
    out["snmp_poll_minutes"] = snmp_min
    out["snmp_reboot_alert"] = "1" if str(data.get("snmp_reboot_alert", current.get("snmp_reboot_alert", "1"))) in (
        "1", "true", "True", "on") else "0"
    out["snmp_health_alert"] = "1" if str(data.get("snmp_health_alert", current.get("snmp_health_alert", "1"))) in (
        "1", "true", "True", "on") else "0"
    raw_cpu = data.get("snmp_cpu_threshold", current.get("snmp_cpu_threshold", "80"))
    if isinstance(raw_cpu, bool):
        raise ValidationError("CPU problem threshold must be a whole number", field="snmp_cpu_threshold")
    try:
        cpu_thresh = int(raw_cpu)
    except (TypeError, ValueError):
        raise ValidationError("CPU problem threshold must be a whole number", field="snmp_cpu_threshold")
    if not 50 <= cpu_thresh <= 99:
        raise ValidationError("CPU problem threshold must be between 50% and 99%", field="snmp_cpu_threshold")
    out["snmp_cpu_threshold"] = str(cpu_thresh)
    return out


def starts_counting(new, current_on, now_ts):
    """Turning an interval / daily / every-N-days schedule on starts counting from now: {sched_last} or {}."""
    if new["sched_on"] == "1" and current_on != "1" and new["sched_mode"] != "semimonthly":
        return {"sched_last": str(now_ts)}
    return {}


def change_backup_starts(new, current_on, now_ts):
    """Turning backup-on-change on counts only changes made from now on: {change_backup_since} or {}."""
    if new.get("change_backup") == "1" and current_on != "1":
        return {"change_backup_since": str(now_ts)}
    return {}


# ---------- backup on configuration change ----------
def change_backups_due(changes, newest_good, tried, now_ts, since_ts, saved=None):
    """Device addresses to back up because their configuration changed, oldest first change first.

    changes: {ip: times of its real changes (a list), or the time of its newest one}; newest_good: {ip: time of its
    newest saved or unchanged backup}; tried: {ip: time of its last change backup}; saved: {ip: time up to which a
    save (save / write memory / commit) covers it}; times are Unix seconds.

    Only changes after the switch was turned on (since_ts), within CHANGE_LOOKBACK_S and after the last good backup
    count. A device with such changes is due at the earliest of:
      - CHANGE_SAVED_QUIET_S after a save that came after its last change (the engineer has finished);
      - CHANGE_QUIET_S after its last change (finished without saving, or a device that saves on its own);
      - CHANGE_DEADLINE_S after its first change not backed up yet - so no change waits longer than that.
    A device whose last change backup did not succeed waits CHANGE_RETRY_S before it is tried again."""
    saved = saved or {}
    due = []
    for ip, times in changes.items():
        plan = change_backup_plan(times, newest_good.get(ip), tried.get(ip), saved.get(ip), now_ts, since_ts)
        if plan and plan["due"] <= now_ts:
            due.append((plan["first"], ip))
    return [ip for _, ip in sorted(due)]


def change_backup_plan(times, good, last_try, save, now_ts, since_ts):
    """When backup-on-change backs up one device (the rules of change_backups_due), or None when no change of it
    waits for a backup. times: its real change times (a list) or the newest one; good: its newest good backup;
    last_try: its last change backup; save: time up to which a save covers it. All Unix seconds.
    Returns {"first", "due", "why"}: why is "saved", "quiet", "deadline" or "retry" (the reason for `due`)."""
    start = max(since_ts, now_ts - CHANGE_LOOKBACK_S)
    times = sorted(times) if isinstance(times, (list, tuple)) else [times]
    pending = [t for t in times if start <= t <= now_ts and (good is None or t > good)]
    if not pending:
        return None
    first, last = pending[0], pending[-1]
    options = [(last + CHANGE_QUIET_S, "quiet"), (first + CHANGE_DEADLINE_S, "deadline")]
    if save is not None and save >= last:
        options.append((save + CHANGE_SAVED_QUIET_S, "saved"))
    due, why = min(options)
    if last_try is not None and (good is None or good < last_try) and last_try + CHANGE_RETRY_S > max(due, now_ts):
        due, why = last_try + CHANGE_RETRY_S, "retry"      # its last change backup did not succeed
    return {"first": first, "due": due, "why": why}


def prune_tried(tried, now_ts):
    """Forget change-backup attempts older than CHANGE_RETRY_S (they no longer hold a device back)."""
    return {ip: ts for ip, ts in tried.items() if now_ts - ts < CHANGE_RETRY_S}


# ---------- when ----------
def schedule_days(values):
    """The configured days of month; a damaged stored value falls back to 1 and 15."""
    try:
        days = sorted({int(x.strip()) for x in str(values.get("sched_days", "1,15")).split(",") if x.strip()})
        return days if days and all(1 <= day <= 31 for day in days) else [1, 15]
    except (TypeError, ValueError):
        return [1, 15]


def days_in_month(days, year, month):
    """The configured days as they fall in this month: a day the month does not have (29-31) becomes its last
    day, so "the 31st" is a month-end backup every month instead of being skipped in shorter months."""
    last = calendar.monthrange(year, month)[1]
    return sorted({min(day, last) for day in days})


def last_run(values):
    """time.time() of the last automatic backup, 0 when it never ran."""
    try:
        return float(values.get("sched_last") or 0)
    except (TypeError, ValueError):
        return 0.0


SAME_DAY_GRACE = timedelta(minutes=15)


def _parse_at(values):
    raw = str(values.get("sched_at") or "").strip()
    try:
        return datetime.strptime(raw, "%H:%M").time()
    except ValueError:
        return datetime.strptime("02:00", "%H:%M").time()


def _parse_every(values, mode):
    try:
        val = int(values.get("sched_every"))
    except (TypeError, ValueError):
        val = 1 if mode == "days" else 60
    return max(1, val) if mode == "days" else max(5, val)


def next_run(values, now):
    """Next automatic backup as 'YYYY-MM-DD HH:MM' in now's time zone, or '' when the schedule is off.
    `now` is an aware datetime in the project time zone."""
    if values["sched_on"] != "1":
        return ""
    last = last_run(values)
    if values["sched_mode"] in ("semimonthly", "daily") and is_due(values, now):
        return now.strftime("%Y-%m-%d %H:%M")
    if values["sched_mode"] == "semimonthly":
        at = _parse_at(values)
        days = schedule_days(values)
        candidates = []
        for offset in range(0, 14):
            month_index = now.month - 1 + offset
            year, month = now.year + month_index // 12, month_index % 12 + 1
            for day in days_in_month(days, year, month):
                candidate = datetime(year, month, day, at.hour, at.minute, tzinfo=now.tzinfo)
                if candidate >= now and (last <= 0 or last < candidate.timestamp()):
                    candidates.append(candidate)
        if not candidates:
            month_index = now.month + 1
            year, month = now.year + (month_index - 1) // 12, (month_index - 1) % 12 + 1
            candidates = [datetime(year, month, day, at.hour, at.minute, tzinfo=now.tzinfo)
                          for day in days_in_month(days, year, month)]
        return min(candidates).strftime("%Y-%m-%d %H:%M")
    if values["sched_mode"] == "daily":
        at = _parse_at(values)
        candidate = datetime.combine(now.date(), at, tzinfo=now.tzinfo)
        if candidate <= now:
            candidate = candidate + timedelta(days=1)
        return candidate.strftime("%Y-%m-%d %H:%M")
    seconds = _parse_every(values, values["sched_mode"]) * (86400 if values["sched_mode"] == "days" else 60)
    due = max(now.timestamp(), last + seconds)
    return datetime.fromtimestamp(due, now.tzinfo).strftime("%Y-%m-%d %H:%M")


def is_due(values, now):
    """True when the schedule says a backup of every device should start now (aware `now`, project zone)."""
    if values["sched_on"] != "1":
        return False
    last = last_run(values)
    mode = values["sched_mode"]
    if mode in ("semimonthly", "daily"):
        configured = schedule_days(values) if mode == "semimonthly" else list(range(1, 32))
        at = _parse_at(values)
        catchup = values.get("sched_catchup", "1") == "1"
        if now.day in days_in_month(configured, now.year, now.month):
            occurrence_today = datetime.combine(now.date(), at, tzinfo=now.tzinfo)
            if now >= occurrence_today and (last <= 0 or last < occurrence_today.timestamp()):
                if catchup or (now - occurrence_today) <= SAME_DAY_GRACE:
                    return True
        # Catch-up: the service was down at the scheduled time -> run the missed backup within 24 hours,
        # but never repeat an occurrence already recorded as run.
        if catchup:
            previous = now.date() - timedelta(days=1)
            if previous.day in days_in_month(configured, previous.year, previous.month):
                occurrence = datetime.combine(previous, at, tzinfo=now.tzinfo)
                return (now >= occurrence and now - occurrence <= timedelta(hours=24)
                        and (last <= 0 or last < occurrence.timestamp()))
        return False
    seconds = _parse_every(values, mode) * (86400 if mode == "days" else 60)
    return now.timestamp() - last >= seconds


# ---------- how long ----------
def retention_months(value):
    """Settings > "Keep logs and backup files for", in months; 0 = Forever."""
    try:
        return max(int(value or 0), 0)
    except (TypeError, ValueError):
        return 0


def retention_cutoff(months, now):
    """Everything older is deleted by the daily clean-up; None = Forever. 12 months = 365 days, 48 = 1461."""
    return now - timedelta(days=round(months * 365.25 / 12)) if months else None


# ---------- retries ----------
def apply_job_results(pending, info, results, intended, cancelled, now, reconnect_seconds, max_days, *, interrupted=False):
    """One job's results applied to the retry queue -> (pending ids, info). Nothing is stored here.

    success or a permanent failure -> leaves the queue (a person must fix a permanent one);
    offline -> waits for its ping (every reconnect_seconds) for at most max_days;
    transient / auth -> retried after RETRY_BACKOFF, then dropped;
    devices the job never reached (crash, power cut), or cancelled by service shutdown -> retried like
    offline ones, unless an operator stopped the job.
    info: {"<id>": {"kind", "n" (queued attempts), "since", "next", "msg"}}."""
    pending, info, attempted = set(pending), dict(info), set()
    retry_interrupted = set()
    for row in results if isinstance(results, list) else []:
        if not isinstance(row, dict) or not str(row.get("device_id", "")).isdigit():
            continue
        dev = int(row["device_id"])
        key, status = str(dev), row.get("status")
        attempted.add(dev)
        prev = info.get(key) or {}
        retry_interrupted.discard(dev)
        if status in ("SUCCESS", "UNCHANGED"):
            pending.discard(dev)
            info.pop(key, None)
            continue
        if status != "FAILED":
            # Only a durable shutdown marker turns explicit cancellations into recoverable work.
            if status == "CANCELLED" and interrupted and not cancelled:
                retry_interrupted.add(dev)
            continue
        kind = row.get("failure") or ("offline" if row.get("offline") is True else "permanent")
        msg = str(row.get("message", ""))[:200]
        if kind == "offline":
            since = prev.get("since", now) if prev.get("kind") == "offline" else now
            if now - since > max_days * 86400:
                pending.discard(dev)
                info.pop(key, None)
                continue
            pending.add(dev)
            info[key] = {"kind": "offline", "n": int(prev.get("n", 0)) if prev.get("kind") == "offline" else 0,
                         "since": since, "next": now + reconnect_seconds, "msg": msg}
        elif kind in RETRY_BACKOFF:
            n = int(prev.get("n", 0)) + 1 if prev.get("kind") == kind else 1
            delays = RETRY_BACKOFF[kind]
            if n > len(delays):                     # tried enough: stays FAILED for a person to look at
                pending.discard(dev)
                info.pop(key, None)
                continue
            pending.add(dev)
            info[key] = {"kind": kind, "n": n, "since": prev.get("since", now) if prev else now,
                         "next": now + delays[n - 1], "msg": msg}
        else:                                       # permanent: needs a person, no automatic retry
            pending.discard(dev)
            info.pop(key, None)
    if not cancelled:
        for dev in ({int(i) for i in intended if str(i).isdigit()} - attempted) | retry_interrupted:
            prev = info.get(str(dev)) or {}
            # An interrupted attempt has not consumed an SSH retry or earned an early attempt.
            try:
                deadline = max(now, float(prev.get("next", now)))
            except (ValueError, TypeError):
                deadline = now
            pending.add(dev)
            info[str(dev)] = {**prev, "kind": prev.get("kind", "offline"), "n": int(prev.get("n", 0)),
                              "since": prev.get("since", now), "next": deadline,
                              "msg": ("The backup was interrupted by service shutdown."
                                      if dev in retry_interrupted else
                                      "The backup job stopped before it reached this device.")}
    return pending, {k: v for k, v in info.items() if str(k).isdigit() and int(k) in pending}


def prune_expired_offline(pending, info, now, max_days):
    """Drop offline devices that stayed unreachable longer than `max_days` -> (pending, info, dropped)."""
    pending, info, dropped = set(pending), dict(info), set()
    limit = max_days * 86400
    for dev in list(pending):
        entry = info.get(str(dev)) or {}
        # A transient/auth retry may lose connectivity before its next SSH attempt.
        # Track that outage separately so reconnecting does not reset the attempt limit.
        since = entry.get("since") if entry.get("kind") == "offline" else entry.get("offline_since")
        if since is not None:
            try:
                age = now - float(since)
            except (TypeError, ValueError):
                age = 0
            if age > limit:
                pending.discard(dev)
                info.pop(str(dev), None)
                dropped.add(dev)
    return pending, info, dropped
