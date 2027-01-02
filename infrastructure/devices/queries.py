"""Devices - the DeviceDirectory port (domain/devices/ports.py): the read queries other features run on the
device inventory (backups, scheduling, monitoring, reports, RADIUS labels).

Everything handed out is plain data - domain Device entities, dicts, tuples or numbers - never a Django row,
so a caller cannot save, delete or lazily query through what it was given. The devices feature itself uses
DjangoDeviceRepository (repositories.py).
"""
from django.db.models import F, Q

from domain.shared.errors import NotFound
from infrastructure.devices.models import Device as DeviceRow
from infrastructure.devices.repositories import to_entity


def _entities(rows):
    return [to_entity(r) for r in rows.select_related("created_by").order_by("id")]


def devices_by_id():
    """[Device] - every device, in the order they were added."""
    return _entities(DeviceRow.objects.all())


def mount_page(paging, term, pinned=None):
    """Limit before projecting mount defaults. Multiple mounts still give one option."""
    from django.db.models import Exists, OuterRef

    rows = DeviceRow.objects.all()
    if term:
        rows = rows.filter(Q(name__icontains=term) | Q(ip__icontains=term) | Q(device_type__icontains=term))
    window, meta = paging.window(rows.count())
    ids = list(rows.order_by("pk").values_list("pk", flat=True)[window])
    if pinned and pinned not in ids:
        ids.append(pinned)
    mounted = DeviceRow.objects.filter(pk=OuterRef("pk"), rack_mounts__isnull=False)
    values = DeviceRow.objects.filter(pk__in=ids).annotate(mounted=Exists(mounted)).values(
        "id", "ip", "name", "device_type", "mounted", "snmp__model_name", "snmp__serial_number",
        "snmp__port_count").order_by("pk")
    devices = []
    for row in values:
        row["snmp"] = {k: row.pop("snmp__" + k) for k in ("model_name", "serial_number", "port_count")}
        devices.append(row)
    return devices, meta


def unracked_page(paging, query):
    from domain.devices.vendors import vendor_meta

    rows = DeviceRow.objects.filter(rack_mounts__isnull=True)
    total = rows.count()
    if query:
        vendors = [key for key, v in vendor_meta().items()
                   if query.lower() in (v["label"] + " " + v["group"]).lower()]
        rows = rows.filter(Q(name__icontains=query) | Q(ip__icontains=query) |
                           Q(device_type__icontains=query) | Q(device_type__in=vendors))
    window, meta = paging.window(rows.count() if query else total)
    meta["unfiltered"] = total
    return list(rows.order_by("pk").values("id", "name", "ip", "port", "device_type", "last_status")[window]), meta


def backup_inventory():
    """Read identity and backup eligibility without credentials or a join to creator accounts."""
    return list(DeviceRow.objects.order_by("id").values_list(
        "id", "name", "ip", "device_type", "backup_enabled", named=True))


def devices_with_ids(ids):
    """[Device] with these ids; an empty list means every device."""
    return _entities(DeviceRow.objects.filter(id__in=list(ids)) if ids else DeviceRow.objects.all())


def devices_with_pks(ids):
    """[Device] with these ids, in the order they were added (none when ids is empty)."""
    return _entities(DeviceRow.objects.filter(id__in=list(ids)))


def devices_with_ips(ips):
    """[Device] with these IP addresses, in the order they were added."""
    return _entities(DeviceRow.objects.filter(ip__in=list(ips)))


def get_device(pk):
    """One Device; NotFound (404) when it does not exist."""
    row = DeviceRow.objects.select_related("created_by").filter(pk=pk).first()
    if not row:
        raise NotFound("Device not found")
    return to_entity(row)


def backup_disabled_ids(ids):
    """IDs explicitly paused for backup only; monitoring never calls this filter."""
    return set(DeviceRow.objects.filter(id__in=list(ids), backup_enabled=False).values_list("pk", flat=True))


def backup_enabled_count(ids):
    return DeviceRow.objects.filter(pk__in=ids, backup_enabled=True).count()


def retry_page(ids, transient, paging):
    from django.db.models import Case, Value, When
    from django.db.models.functions import Coalesce, Lower, NullIf

    rows = DeviceRow.objects.filter(pk__in=ids, backup_enabled=True)
    window, pagination = paging.window(rows.count())
    priority = Case(When(pk__in=transient, then=0), default=1)
    name = Lower(Coalesce(NullIf("name", Value("")), "ip"))
    return list(rows.order_by(priority, name, "pk").values("id", "name", "ip")[window]), pagination


def device_names(pk_list):
    """[{id, name, ip, last_status, last_run}] for these ids (alerts)."""
    return list(DeviceRow.objects.filter(pk__in=pk_list).values("id", "name", "ip", "last_status", "last_run"))


def failing_devices():
    """Devices whose latest backup attempt FAILED (current state), newest first - for the notifications centre."""
    from infrastructure.devices.operations import maintained
    return list(DeviceRow.objects.filter(last_status="FAILED", backup_enabled=True).exclude(pk__in=maintained())
                .order_by(F("last_run").desc(nulls_last=True), "-id")
                .values("id", "name", "ip", "last_status", "last_run"))


def find_by_name_or_ip(value):
    """True when a device has this name or IP (case-insensitive)."""
    return DeviceRow.objects.filter(Q(name__iexact=value) | Q(ip__iexact=value)).exists()


def owner_ip_by_name(name, exclude_ip=""):
    """IP of another configured device that already uses this hostname, or ''."""
    rows = DeviceRow.objects.filter(name__iexact=name)
    if exclude_ip:
        rows = rows.exclude(ip=exclude_ip)
    return rows.order_by("id").values_list("ip", flat=True).first() or ""


def id_ip_pairs(ids=None):
    """[(id, ip)] of these devices (all when ids is empty) - what the ping monitor needs."""
    rows = DeviceRow.objects.all()
    if ids:
        rows = rows.filter(id__in=ids)
    return list(rows.values_list("id", "ip"))


def inventory_destinations(hosts):
    """Read only the matching addresses. A sweep shares this result across its network workers."""
    return frozenset(DeviceRow.objects.filter(ip__in=hosts).order_by().values_list("ip", flat=True))


def device_count():
    return DeviceRow.objects.count()


def type_and_status():
    """[(device_type, last_status)] of every device - the Dashboard vendor and result charts."""
    return [(kind, status if enabled else "PAUSED") for kind, status, enabled in
            DeviceRow.objects.values_list("device_type", "last_status", "backup_enabled")]


def names_by_ip():
    """{ip: name} of every named device (to label RADIUS logins)."""
    return {ip: name for ip, name in DeviceRow.objects.values_list("ip", "name") if name}


def maintenance_ids():
    from infrastructure.devices.operations import muted_ids
    return muted_ids()
