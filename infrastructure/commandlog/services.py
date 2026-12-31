"""Writes for Command History: what the syslog receiver hands over, and the daily clean-up."""
import logging
import time
from datetime import datetime

from django.db import DatabaseError, connection, transaction
from django.db.models import F
from django.utils import timezone

from core.alerts import send_alert
from domain.commandlog import hardware_alarms
from infrastructure.radius import services as radius
from infrastructure.scheduling.selectors import get_setting, retention_cutoff

from infrastructure.commandlog.models import (BreakGlassLogin, CommandEvent, HardwareAlarm, ReceiverState,
                                              SyslogLoss, SyslogSource, SyslogSpoolCheckpoint)
from domain.commandlog.rules import REJECTED_FOR
from domain.commandlog.syslog_parsers import redact_command

logger = logging.getLogger("dbms")

MAX_NAMED = 10000
RADIUS_NAME_BACKOFF = 60.0
_named = set()   # (ip, hostname) already offered to NAS Clients by this receiver process
_radius_retry_at = 0.0


def record(events, stats, now=None, *, defer_names=False):
    """Save one batch from the receiver.
    events: [{"device_ip", "username", "kind", ...}]   stats: {ip: {"received": n, "recognized": n, "sample": str}}"""
    now = now or timezone.now()
    with transaction.atomic():
        if events:
            CommandEvent.objects.bulk_create([CommandEvent(received_at=e.get("at", now), device_ip=e["device_ip"],
                                                           username=e["username"], source_ip=e["source_ip"],
                                                           kind=e["kind"], command=redact_command(e["command"]),
                                                           result=e["result"], vendor=e["vendor"])
                                              for e in events], batch_size=500)
        if stats:
            _upsert_sources(stats, now)
    if defer_names:
        transaction.on_commit(lambda: _name_sources(stats), robust=True)
    else:
        _name_sources(stats)


def _name_sources(stats):
    """Best-effort RADIUS label sync, only after a spooled batch commits."""
    now_mono = time.monotonic()
    if now_mono >= _radius_retry_at:
        keys = {(ip, s["hostname"]) for ip, s in stats.items() if s.get("hostname")}
        if len(_named | keys) > MAX_NAMED:
            _named.clear()
        pending = keys - _named
        if pending:
            try:
                radius.name_nas_batch_from_syslog(pending)
                _named.update(pending)
            except Exception:
                globals()["_radius_retry_at"] = now_mono + RADIUS_NAME_BACKOFF
                logger.exception("Could not name NAS Clients entries from syslog")


SOURCE_BATCH_SIZE = 500


def _upsert_sources(stats, now):
    """PostgreSQL atomic upserts: no read/modify/write race and no query per device.

    Preserve first_seen and the previous sample/hostname when the batch has none.
    Sort keys for consistent lock order even when batches overlap.
    """
    table = connection.ops.quote_name(SyslogSource._meta.db_table)
    rows = [(ip, now, now, s["received"], s["recognized"],
             redact_command(s.get("sample") or "", 500), (s.get("hostname") or "")[:64])
            for ip, s in sorted(stats.items())]
    # Keep statement/parameter sizes bounded. PostgreSQL supports these conflict
    # expressions, unlike Django bulk_create(update_conflicts=True) which overwrites.
    suffix = f"""
        ON CONFLICT (ip) DO UPDATE SET
            last_seen = GREATEST({table}.last_seen, EXCLUDED.last_seen),
            received = {table}.received + EXCLUDED.received,
            recognized = {table}.recognized + EXCLUDED.recognized,
            last_unrecognized = COALESCE(NULLIF(EXCLUDED.last_unrecognized, ''), {table}.last_unrecognized),
            hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), {table}.hostname)
    """
    with connection.cursor() as cursor:
        for start in range(0, len(rows), SOURCE_BATCH_SIZE):
            batch = rows[start:start + SOURCE_BATCH_SIZE]
            values = ", ".join(["(%s, %s, %s, %s, %s, %s, %s)"] * len(batch))
            cursor.execute(
                f"INSERT INTO {table} (ip, first_seen, last_seen, received, recognized, last_unrecognized, hostname) "
                + "VALUES " + values + suffix,
                [value for row in batch for value in row],
            )


# ---------- hardware alarms (power supply, fan, temperature, CPU) ----------
def hardware_alarms_on():
    """System Settings > Hardware alarms (on unless an administrator turned it off)."""
    return get_setting("hardware_alarms") != "0"


def alarm_sound_on():
    """System Settings > Hardware alarms > Ring in the browser (on unless an administrator turned it off)."""
    return get_setting("alarm_sound") != "0"


def record_alarms(alarms, *, defer_alerts=False):
    """Open, repeat or close hardware alarms, in the order they arrived.
    alarms: [{"device_ip", "kind", "part", "state" ("raise" | "clear"), "text", "at"}]. A raise of an alarm that is
    open already only counts again; a "fine again" for a part closes that part (and an open one with no part),
    without a part it closes every open alarm of that kind on the device."""
    created = []
    with transaction.atomic():
        for a in alarms:
            open_ = HardwareAlarm.objects.filter(device_ip=a["device_ip"], kind=a["kind"], cleared_at__isnull=True)
            if a["state"] == "clear":
                if a["part"]:
                    open_ = open_.filter(part__in=(a["part"], ""))
                open_.update(cleared_at=a["at"], cleared_by="")
                continue
            row = open_.filter(part=a["part"]).first()
            if row:
                HardwareAlarm.objects.filter(pk=row.pk).update(last_at=a["at"], count=F("count") + 1, text=a["text"])
            else:
                HardwareAlarm.objects.create(device_ip=a["device_ip"], kind=a["kind"], part=a["part"], text=a["text"],
                                             first_at=a["at"], last_at=a["at"])
                created.append(a)
    if defer_alerts:
        transaction.on_commit(lambda: _send_alarm_alerts(created), robust=True)
    else:
        _send_alarm_alerts(created)


def _send_alarm_alerts(created):
    """Notifications are best effort, not part of the durable audit record."""
    from infrastructure.devices.operations import muted_ips
    quiet = muted_ips() if created else set()
    for a in created:
        # Optical reports are added to Dashboard and bell only; no new email flood.
        if a["device_ip"] in quiet or a["kind"] == "optical":
            continue
        lbl = hardware_alarms.label(a["kind"], a["part"])
        title = f"VAULT Hardware Alarm: {lbl} ({a['device_ip']})"
        body = f"{title}\n{a['text']}"
        send_alert(title, body, dedup_key=f"hwalarm:{a['device_ip']}:{a['kind']}:{a['part']}")


def dismiss_alarm(alarm_id, username, now=None):
    """An administrator closes an open alarm the device will not clear itself (a power supply taken out for
    good). Returns {device_ip, kind, part} of the closed alarm, or None when there is no such open alarm."""
    row = HardwareAlarm.objects.filter(pk=alarm_id, cleared_at__isnull=True).first()
    if row is None:
        return None
    updated = HardwareAlarm.objects.filter(pk=row.pk, cleared_at__isnull=True).update(
        cleared_at=now or timezone.now(), cleared_by=username[:150])
    if not updated:
        return None
    return {"device_ip": row.device_ip, "kind": row.kind, "part": row.part}


def silence_alarm(alarm_id, username, now=None):
    """Stop an open alarm ringing on every screen; it stays open until it clears. Returns {device_ip, kind, part},
    or None when there is no such open alarm that still rings."""
    row = HardwareAlarm.objects.filter(pk=alarm_id, cleared_at__isnull=True, silenced_at__isnull=True).first()
    if row is None:
        return None
    updated = HardwareAlarm.objects.filter(
        pk=row.pk, cleared_at__isnull=True, silenced_at__isnull=True
    ).update(silenced_at=now or timezone.now(), silenced_by=username[:150])
    if not updated:
        return None
    return {"device_ip": row.device_ip, "kind": row.kind, "part": row.part}


def silence_all_alarms(username, kinds, now=None):
    """Silence every open alarm of `kinds` that still rings. Returns how many."""
    return HardwareAlarm.objects.filter(cleared_at__isnull=True, silenced_at__isnull=True, kind__in=kinds).update(
        silenced_at=now or timezone.now(), silenced_by=username[:150])


def break_glass_on():
    """System Settings > Login without RADIUS (on unless an administrator turned it off)."""
    return get_setting("break_glass") != "0"


def record_break_glass(rows, now=None):
    """Open a break-glass alarm for each login not recorded yet (event_id is unique). Returns how many are new."""
    now = now or timezone.now()
    have = set(BreakGlassLogin.objects.filter(event_id__in=[r["id"] for r in rows]).values_list("event_id", flat=True))
    new = [BreakGlassLogin(event_id=r["id"], device_ip=r["device_ip"], username=r["username"][:64],
                           source_ip=(r.get("source_ip") or "")[:64], at=r["at"], found_at=now)
           for r in rows if r["id"] not in have]
    BreakGlassLogin.objects.bulk_create(new, ignore_conflicts=True)
    return len(new)


def acknowledge_break_glass(row_id, username, now=None):
    """An administrator has looked at an open break-glass login -> {device_ip, username}, or None when there is
    no such open alarm."""
    row = BreakGlassLogin.objects.filter(pk=row_id, acknowledged_at__isnull=True).first()
    if row is None:
        return None
    updated = BreakGlassLogin.objects.filter(pk=row.pk, acknowledged_at__isnull=True).update(
        acknowledged_at=now or timezone.now(), acknowledged_by=username[:150])
    if not updated:
        return None
    return {"device_ip": row.device_ip, "username": row.username}


@transaction.atomic
def heartbeat(port, rejected=0, rejected_ip="", dropped=0, started=False, now=None):
    """The receiver is alive; add the messages it refused since the last heartbeat."""
    now = now or timezone.now()
    row, _ = ReceiverState.objects.get_or_create(pk=1)
    changes = {"heartbeat": now, "port": port, "dropped": F("dropped") + dropped}
    if dropped:
        SyslogLoss.objects.create(recorded_at=now, dropped=dropped)
    if rejected:
        # count refused messages per spell: after a quiet day the count starts again (domain/commandlog/rules.py REJECTED_FOR)
        fresh = row.rejected_at is None or now - row.rejected_at > REJECTED_FOR
        changes.update(rejected=rejected if fresh else F("rejected") + rejected, rejected_at=now)
    if started:
        changes["started_at"] = now
    if rejected_ip:
        changes["rejected_last_ip"] = rejected_ip[:45]
    ReceiverState.objects.filter(pk=1).update(**changes)


@transaction.atomic
def record_spooled_batch(stream, sequence, batch, port):
    """Claim a FIFO batch exactly once *in the application database*.

    The receipt, audit events, source increments, alarm updates and loss
    counters share one transaction. A replay after commit but before local
    deletion is a no-op, including for alarms and counters. The receiver
    serializes local batches; a second worker cannot double-apply a receipt.
    """
    SyslogSpoolCheckpoint.objects.get_or_create(stream=stream)
    checkpoint = SyslogSpoolCheckpoint.objects.select_for_update().get(stream=stream)
    if checkpoint.sequence >= sequence:
        return False
    if sequence != checkpoint.sequence + 1:
        # The local exclusive FIFO never skips a committed sequence. A gap
        # could mean a restored database or a broken/copied spool; do not
        # silently mark an intervening batch as already processed.
        logger.error("Syslog spool sequence gap; preserve the spool and reconcile the database receipt")
        raise DatabaseError("Syslog spool sequence gap; reconcile the spool and database receipt")
    captured = datetime.fromisoformat(batch["captured_at"])
    events = [dict(e, at=datetime.fromisoformat(e["at"])) for e in batch["events"]]
    alarms = [dict(a, at=datetime.fromisoformat(a["at"])) for a in batch["alarms"]]
    record(events, batch["stats"], now=captured, defer_names=True)
    if alarms:
        record_alarms(alarms, defer_alerts=True)
    # The heartbeat is current even when queued events are much older.
    heartbeat(port, batch["rejected"], batch["rejected_ip"], batch["dropped"])
    checkpoint.sequence = sequence
    checkpoint.save(update_fields=["sequence"])
    return True


DISMISSABLE = {   # Session Log notes an administrator may clear; each comes back with the next such message
    "rejected": {"rejected": 0, "rejected_last_ip": "", "rejected_at": None},   # "log messages were ignored"
    "dropped": {"dropped": 0},                                                   # "messages were dropped"
}


def dismiss_note(note):
    """Clear one Session Log note (a key of DISMISSABLE). Returns False for an unknown note."""
    if note not in DISMISSABLE:
        return False
    ReceiverState.objects.filter(pk=1).update(**DISMISSABLE[note])
    return True


def prune_old_events(now=None):
    """Delete Session Log events (logins, commands, changes) older than Settings > "Keep logs and backup files
    for" (Forever = keep all). Runs once a day from the background threads. Returns the number of rows removed."""
    cutoff = retention_cutoff(now)
    if cutoff is None:
        return 0
    removed = 0
    while True:                       # in slices, so a large table never locks for long
        ids = list(CommandEvent.objects.filter(received_at__lt=cutoff).values_list("id", flat=True)[:5000])
        if not ids:
            break
        removed += CommandEvent.objects.filter(id__in=ids).delete()[0]
    removed += SyslogLoss.objects.filter(recorded_at__lt=cutoff).delete()[0]
    removed += HardwareAlarm.objects.filter(cleared_at__lt=cutoff).delete()[0]   # closed alarms; open ones stay
    removed += BreakGlassLogin.objects.filter(acknowledged_at__lt=cutoff).delete()[0]   # acknowledged break-glass
    if removed:
        logger.info("Session Log: removed %s entries older than the retention period", removed)
    return removed
