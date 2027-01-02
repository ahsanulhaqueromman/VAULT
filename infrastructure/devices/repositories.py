"""Devices - DeviceRepository implemented with the Django ORM (PostgreSQL).

The only place that turns Device rows into domain entities and back. Use cases never see a model.
"""
from contextlib import contextmanager

from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone

from domain.devices.entities import Device, SavedLogin
from domain.shared.errors import Conflict, NotFound
from infrastructure.devices.models import Device as DeviceRow

FIELDS = ("name", "ip", "device_type", "port", "username", "password", "secret", "command", "last_status",
          "last_run", "schedule_override", "schedule_days", "schedule_time", "backup_enabled")
EDITABLE_FIELDS = ("name", "ip", "device_type", "port", "username", "password", "secret", "command",
                   "schedule_override", "schedule_days", "schedule_time", "backup_enabled")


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

    def inventory_index(self, *, search, sort):
        """Only fields used by filters and ranking. Load full records for the visible page separately."""
        fields = ["id", "ip", "last_status", "backup_enabled"]
        if search or sort == "name":
            fields.append("name")
        if search:
            fields.extend(("device_type", "username"))
        if sort == "when":
            fields.append("last_run")
        return list(DeviceRow.objects.order_by("id").values_list(*fields, named=True))

    def search_directory(self):
        return list(DeviceRow.objects.values("id", "name", "ip", "device_type", "last_status"))

    def device_count(self):
        return DeviceRow.objects.count()

    def list_all(self, ids=None):
        """Full device details for the selected IDs or the whole inventory for exports."""
        rows = DeviceRow.objects.order_by("id")
        if ids is not None:
            rows = rows.filter(pk__in=ids)
        cols = ("pk", "created_at", "created_by_id", "created_by__username", *FIELDS)
        return [Device(id=v[0], created_at=v[1], created_by_id=v[2], created_by_name=(v[3] or "") if v[2] else "",
                       **dict(zip(FIELDS, v[4:])))
                for v in rows.values_list(*cols)]

    def ip_in_use(self, ip, exclude_id=None):
        rows = DeviceRow.objects.filter(ip=ip)
        if exclude_id is not None:
            rows = rows.exclude(pk=exclude_id)
        return rows.exists()

    def existing_ips(self):
        return set(DeviceRow.objects.values_list("ip", flat=True))

    @contextmanager
    def edit(self, device_id):
        with transaction.atomic():
            row = DeviceRow.objects.select_for_update().filter(pk=device_id).first()
            if row is None:
                raise NotFound("Device not found")
            yield to_entity(row)

    def atomic(self):
        return transaction.atomic()

    def save(self, device, *, reset_backup=False):
        values = {f: getattr(device, f) for f in FIELDS}
        try:
            if device.id is None:
                # Isolate duplicate inserts so the outer import transaction can continue.
                with transaction.atomic():
                    row = DeviceRow.objects.create(created_by_id=device.created_by_id, **values)
                device.id, device.created_at = row.pk, row.created_at
            else:
                fields = {f: values[f] for f in EDITABLE_FIELDS}
                if reset_backup:
                    from django.utils import timezone
                    from infrastructure.devices.models import PortReading, Replacement
                    from infrastructure.backups.models import RecoveryPoint
                    from infrastructure.monitoring.ping_state import forget_device
                    forget_device(device.id)
                    RecoveryPoint.objects.filter(device_id=device.id).delete()
                    fields.update(live_generation=F("live_generation") + 1, last_status="", last_run=None, maintenance_until=None, ports_polled_at=None)
                    PortReading.objects.filter(device_id=device.id).delete()
                    Replacement.objects.filter(device_id=device.id, acknowledged_at=None).update(
                        acknowledged_at=timezone.now())
                DeviceRow.objects.filter(pk=device.id).update(**fields)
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

    def record_backup_status(self, device_id, status, name="", *, expected_ip=None):
        fields = {"last_status": status, "last_run": timezone.now()}
        if name:
            fields["name"] = name
        rows = DeviceRow.objects.filter(pk=device_id)
        if expected_ip is not None:
            rows = rows.filter(ip=expected_ip)
        return rows.update(**fields)
