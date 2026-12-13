"""Devices - DeviceRepository implemented with the Django ORM (PostgreSQL).

The only place that turns Device rows into domain entities and back. Use cases never see a model.
"""
from django.db import IntegrityError
from django.utils import timezone

from domain.devices.entities import Device, SavedLogin
from domain.shared.errors import Conflict
from infrastructure.devices.models import Device as DeviceRow

FIELDS = ("name", "ip", "device_type", "port", "username", "password", "secret", "command", "last_status",
          "last_run", "schedule_override", "schedule_days", "schedule_time",
          "maintenance_until", "maintenance_reason")
EDITABLE_FIELDS = ("name", "ip", "device_type", "port", "username", "password", "secret", "command",
                   "schedule_override", "schedule_days", "schedule_time")


def to_entity(row):
    creator = row.created_by if row.created_by_id else None
    return Device(id=row.pk, created_at=row.created_at, created_by_id=row.created_by_id,
                  created_by_name=creator.username if creator else "",
                  **{f: getattr(row, f) for f in FIELDS})


class DjangoDeviceRepository:
    def _rows(self):
        return DeviceRow.objects.select_related("created_by")

    def get(self, device_id):
        row = self._rows().filter(pk=device_id).first()
        return to_entity(row) if row else None

    def list_all(self):
        """Every device, in one query. Plain values, not model objects: building 20,000 model instances was most of
        the time of every Device Inventory request."""
        cols = ("pk", "created_at", "created_by_id", "created_by__username", *FIELDS)
        return [Device(id=v[0], created_at=v[1], created_by_id=v[2], created_by_name=(v[3] or "") if v[2] else "",
                       **dict(zip(FIELDS, v[4:])))
                for v in DeviceRow.objects.order_by("id").values_list(*cols)]

    def ip_in_use(self, ip, exclude_id=None):
        rows = DeviceRow.objects.filter(ip=ip)
        if exclude_id is not None:
            rows = rows.exclude(pk=exclude_id)
        return rows.exists()

    def existing_ips(self):
        return set(DeviceRow.objects.values_list("ip", flat=True))

    def save(self, device):
        values = {f: getattr(device, f) for f in FIELDS}
        try:
            if device.id is None:
                row = DeviceRow.objects.create(created_by_id=device.created_by_id, **values)
                device.id, device.created_at = row.pk, row.created_at
            else:
                DeviceRow.objects.filter(pk=device.id).update(**{f: values[f] for f in EDITABLE_FIELDS})
        except IntegrityError:
            raise Conflict("A device with this IP address already exists", field="ip")
        return device

    def delete(self, device_id):
        DeviceRow.objects.filter(pk=device_id).delete()

    def delete_many(self, ids):
        rows = DeviceRow.objects.all() if ids is None else DeviceRow.objects.filter(id__in=list(ids))
        return rows.delete()[1].get(DeviceRow._meta.label, 0)

    def saved_login(self, credential_id):
        try:
            row = DeviceRow.objects.only("id", "username", "password").get(pk=int(credential_id))
        except (TypeError, ValueError, DeviceRow.DoesNotExist):
            return None
        return SavedLogin(credential_id=row.pk, username=row.username, password=row.password)

    def with_login(self):
        rows = DeviceRow.objects.exclude(password="").exclude(username="").order_by("-id")
        return [to_entity(r) for r in rows.select_related("created_by")]

    def set_login(self, ids, username, password):
        return DeviceRow.objects.filter(id__in=list(ids)).update(username=username, password=password)

    def record_backup_status(self, device_id, status, name=""):
        fields = {"last_status": status, "last_run": timezone.now()}
        if name:
            fields["name"] = name
        DeviceRow.objects.filter(pk=device_id).update(**fields)

    def set_maintenance(self, device_id, until, reason=""):
        DeviceRow.objects.filter(pk=device_id).update(maintenance_until=until, maintenance_reason=reason)
