"""Devices - read queries other features still run on the device table (backups, scheduling, monitoring,
reports, RADIUS labels). They return Django rows, because those features are not migrated to the clean
layers yet; the devices feature itself uses DjangoDeviceRepository (repositories.py) and entities.
"""
from core.exceptions import ApiError

from infrastructure.devices.models import Device






def devices_by_id():
    """Every device in the order they were added (exports)."""
    return Device.objects.all().order_by("id")


def devices_with_ids(ids):
    """The devices with these ids; an empty list means every device."""
    return list(Device.objects.filter(id__in=ids) if ids else Device.objects.all())


def get_device(pk):
    """One device, or a 404 answer when it does not exist."""
    device = Device.objects.filter(pk=pk).first()
    if not device:
        raise ApiError(404, "Device not found")
    return device










def device_names(pk_list):
    """[{id, name, ip, last_status, last_run}] for these ids (alerts)."""
    return list(Device.objects.filter(pk__in=pk_list).values("id", "name", "ip", "last_status", "last_run"))


def failing_devices():
    """Devices whose latest backup attempt FAILED (current state), newest first - for the notifications centre."""
    return list(Device.objects.filter(last_status="FAILED").order_by("-last_run")
                .values("id", "name", "ip", "last_status", "last_run"))


def find_by_name_or_ip(value):
    """True when a device has this name or IP (case-insensitive)."""
    from django.db.models import Q
    return Device.objects.filter(Q(name__iexact=value) | Q(ip__iexact=value)).exists()


def id_ip_pairs(ids=None):
    """[(id, ip)] of these devices (all when ids is empty) - what the ping monitor needs."""
    rows = Device.objects.only("id", "ip")
    if ids:
        rows = rows.filter(id__in=ids)
    return [(d.id, d.ip) for d in rows]


def device_count():
    return Device.objects.count()


def type_and_status():
    """[(device_type, last_status)] of every device - the Dashboard vendor and result charts."""
    return list(Device.objects.values_list("device_type", "last_status"))

def names_by_ip():
    """{ip: name} of every named device (to label RADIUS logins)."""
    return {ip: name for ip, name in Device.objects.values_list("ip", "name") if name}


def devices_with_pks(pks):
    """These devices, in the order they were added."""
    return list(Device.objects.filter(pk__in=pks).order_by("id"))


def devices_with_ips(ips):
    """The devices with these IP addresses, in the order they were added."""
    return list(Device.objects.filter(ip__in=ips).order_by("id"))
