"""Per-account pins, timed maintenance and inventory readings. No credentials in responses."""
from datetime import timedelta

from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone

from domain.shared.errors import NotFound
from infrastructure.devices.models import Device, Favourite, PortReading, Replacement


def maintained():
    return Device.objects.filter(maintenance_until__gt=timezone.now())


def muted_ids():
    return set(maintained().values_list("pk", flat=True))


def muted_ips():
    return set(maintained().values_list("ip", flat=True))


def inventory_flags(user_id, ids):
    ids = list(ids)
    pins = set(Favourite.objects.filter(user_id=user_id, device_id__in=ids).values_list("device_id", flat=True))
    times = dict(maintained().filter(pk__in=ids).values_list("pk", "maintenance_until"))
    return {i: {"favourite": i in pins, "maintenance_until": times.get(i)} for i in ids}


def overview(user_id):
    fields = ("id", "name", "ip", "last_status", "last_run", "maintenance_until", "backup_enabled")
    pins = Device.objects.filter(favourite__user_id=user_id).values(*fields)
    alarms = (Replacement.objects.filter(acknowledged_at=None).exclude(device__in=maintained())
              .select_related("device").defer("device__password", "device__secret").order_by("-id"))
    return {"pins": list(pins), "maintenance": list(maintained().values(*fields)),
            "replacements": [{"id": r.pk, "device_id": r.device_id, "name": r.device.name, "ip": r.ip,
                              "previous": r.previous, "current": r.current, "at": r.detected_at,
                              "backup": "paused" if not r.device.backup_enabled else ("saved" if r.snapshot_at else (
                                  "failed" if r.device.last_status == "FAILED" else r.dispatch))} for r in alarms]}


def set_pin(user_id, pk, enabled):
    if not Device.objects.filter(pk=pk).exists():
        raise NotFound("Device not found")
    if enabled:
        Favourite.objects.get_or_create(user_id=user_id, device_id=pk)
    else:
        Favourite.objects.filter(user_id=user_id, device_id=pk).delete()


def maintenance(pk, minutes):
    until = timezone.now() + timedelta(minutes=minutes) if minutes else None
    if not Device.objects.filter(pk=pk).update(maintenance_until=until):
        raise NotFound("Device not found")
    return until


def acknowledge(pk, event_id):
    if not Replacement.objects.filter(pk=event_id, device_id=pk, acknowledged_at=None).update(
            acknowledged_at=timezone.now()):
        raise NotFound("Replacement already acknowledged or unavailable")


def search_ports(text, offset):
    ports = PortReading.objects.exclude(device__snmp__enabled=False)
    records = ports.filter(Q(name__icontains=text) | Q(description__icontains=text) |
                           Q(device__name__icontains=text) | Q(device__ip__icontains=text))
    page = list(records.order_by("device_id", "index").values(
        "device_id", "device__name", "device__ip", "name", "description", "admin", "oper",
        "rx", "rx_at", "polled_at", "device__ports_polled_at")[offset:offset+51])
    for row in page:
        # Older installations have only per-port timestamps until the next successful poll.
        row["polled_at"] = row.pop("device__ports_polled_at") or row["polled_at"]
    return {"rows": page[:50], "more": len(page) > 50,
            "indexed": ports.values("device_id").distinct().count(), "total": Device.objects.count()}


@transaction.atomic
def update_ports(device_id, ip, ports, at, *, live=False):
    if not ports:
        return
    device = Device.objects.select_for_update().only("ports_polled_at").filter(pk=device_id, ip=ip).first()
    if device is None or (device.ports_polled_at and device.ports_polled_at > at):
        return False
    existing = PortReading.objects.filter(device_id=device_id)
    old = {p.index: p for p in existing}
    if device.ports_polled_at is None and any(p.polled_at > at for p in old.values()):
        return False

    # IF-MIB indexes are unique on a device. A port can be renamed or removed.
    added, changed = [], []
    fields = ("name", "description", "admin", "oper", "rx", "rx_at")
    for index, port in {p.index: p for p in ports}.items():
        previous = old.pop(index, None)
        name = (port.name or port.descr or str(index))[:255].replace("\x00", "")
        description = (port.alias or (port.descr if port.descr != name else ""))[:1024].replace("\x00", "")
        rx = port.rx_power_dbm
        rx_at = at if rx is not None else None
        if not live and previous and previous.name == name and rx is None:
            rx, rx_at = previous.rx, previous.rx_at
        values = (name, description, port.admin_status, port.oper_status, rx, rx_at)
        if previous and all(getattr(previous, key) == value for key, value in zip(fields, values)):
            continue
        row = previous or PortReading(device_id=device_id, index=index)
        for key, value in zip(fields, values):
            setattr(row, key, value)
        row.polled_at = at
        (changed if previous else added).append(row)

    if old:
        existing.filter(pk__in=[p.pk for p in old.values()]).delete()
    if added:
        PortReading.objects.bulk_create(added, batch_size=500)
    if changed:
        PortReading.objects.bulk_update(changed, [*fields, "polled_at"], batch_size=100)
    Device.objects.filter(pk=device_id).update(ports_polled_at=at)
    return True


def dispatch_replacement(event_id):
    """After commit, reuse the queue which defers device edits during an active job."""
    import logging
    from core.alerts import send_alert
    from infrastructure.backups.backup_jobs import start_job
    from infrastructure.devices.queries import devices_with_pks

    event = Replacement.objects.filter(pk=event_id, device__ip=F("ip")).first()
    if not event:
        return
    status = "failed"
    try:
        targets = [d for d in devices_with_pks([event.device_id]) if d.ip == event.ip]
        if targets and not targets[0].backup_enabled:
            status = "paused"
            job = None
        else:
            job = start_job(targets, reason="device-replaced", started_by="SNMP")
        if job:
            status = "queued" if job == "queued" else "started"
    except Exception:
        logging.getLogger("dbms").exception("Replacement backup dispatch failed for device %s", event.device_id)
    Replacement.objects.filter(pk=event_id).update(dispatch=status)
    if not maintained().filter(pk=event.device_id).exists():
        send_alert(f"VAULT chassis serial changed: {event.ip}",
                   f"{event.previous} -> {event.current}. Backup {status}. Check the device identity in VAULT.",
                   dedup_key=f"replacement:{event_id}")
