"""Django adapters for the compliance ports (domain/compliance/ports.py)."""
from dataclasses import asdict

from django.utils import timezone

from domain.compliance.entities import Baseline, DeviceCompliance, Finding, Rule
from domain.shared.errors import NotFound
from infrastructure.compliance.models import ComplianceResult, ComplianceRule, ConfigBaseline
from infrastructure.devices.models import Device


def _rule(row):
    return Rule(row.id, row.name, row.pattern, row.kind, row.severity, tuple(row.device_types or ()),
                row.description, row.enabled)


class DjangoRuleRepository:
    def all(self):
        return [_rule(r) for r in ComplianceRule.objects.all()]

    def get(self, rule_id):
        row = ComplianceRule.objects.filter(pk=rule_id).first() if str(rule_id).isdigit() else None
        return _rule(row) if row else None

    def save(self, rule):
        fields = dict(name=rule.name, pattern=rule.pattern, kind=rule.kind, severity=rule.severity,
                      device_types=list(rule.device_types), description=rule.description, enabled=rule.enabled)
        if rule.id is None:
            return _rule(ComplianceRule.objects.create(**fields))
        ComplianceRule.objects.filter(pk=rule.id).update(**fields)
        return self.get(rule.id)

    def delete(self, rule_id):
        ComplianceRule.objects.filter(pk=rule_id).delete()

    def names(self):
        return set(ComplianceRule.objects.values_list("name", flat=True))


class DjangoResultRepository:
    @staticmethod
    def _entity(row):
        return DeviceCompliance(row.device_id, row.checked_at, row.filename, [Finding(**f) for f in row.findings],
                                row.baseline, row.drift_added, row.drift_removed)

    def save(self, r):
        ComplianceResult.objects.update_or_create(device_id=r.device_id, defaults=dict(
            checked_at=r.checked_at, filename=r.filename[:500], status=r.status,
            findings=[asdict(f) for f in r.findings], baseline=r.baseline[:500],
            drift_added=r.drift_added, drift_removed=r.drift_removed))

    def all(self):
        """Results of devices still in the inventory (a deleted device's result is dropped on the way)."""
        ComplianceResult.objects.exclude(device_id__in=Device.objects.values("id")).delete()
        return [self._entity(r) for r in ComplianceResult.objects.all()]

    def get(self, device_id):
        row = ComplianceResult.objects.filter(pk=device_id).first()
        return self._entity(row) if row else None


class DjangoBaselineRepository:
    @staticmethod
    def _entity(row):
        return Baseline(row.device_id, row.filename, row.approved_by, row.approved_at, row.note)

    def get(self, device_id):
        row = ConfigBaseline.objects.filter(pk=device_id).first()
        return self._entity(row) if row else None

    def save(self, b):
        ConfigBaseline.objects.update_or_create(device_id=b.device_id, defaults=dict(
            filename=b.filename[:500], approved_by=b.approved_by[:150], approved_at=b.approved_at, note=b.note))

    def delete(self, device_id):
        ConfigBaseline.objects.filter(pk=device_id).delete()

    def all(self):
        return [self._entity(r) for r in ConfigBaseline.objects.all()]


class BackupConfigStore:
    """Saved configurations on disk (data_access/backups/repositories), found by device id: the folder of the
    device's newest good backup, else its name, else its address (the same lookup as the Backups tree)."""

    def devices(self):
        return list(Device.objects.order_by("id").values_list("id", "name", "ip", "device_type"))

    def device(self, device_id):
        return Device.objects.filter(pk=device_id).values_list("id", "name", "ip", "device_type").first()

    def _folder(self, device_id):
        from data_access.backups import repositories as storage
        from database.backups.models import BackupLog, Status
        device = self.device(device_id)
        if not device:
            return None
        _, name, ip, _ = device
        last = (BackupLog.objects.filter(ip=ip, status__in=(Status.SUCCESS, Status.UNCHANGED))
                .order_by("-id").values_list("name", flat=True).first())
        for candidate in (last, name, ip.replace(".", "_")):
            if candidate and storage.device_folder(candidate).is_dir():
                return storage.device_folder(candidate)
        return None

    def latest(self, device_id):
        from data_access.backups import repositories as storage
        folder = self._folder(device_id)
        files = storage.versions(folder) if folder else []
        if not files:
            return None
        return files[-1].relative_to(folder).as_posix(), storage.read_text(files[-1])

    def version(self, device_id, filename):
        from core.exceptions import ApiError
        from data_access.backups import repositories as storage
        folder = self._folder(device_id)
        if not folder:
            raise NotFound("This device has no saved configuration")
        try:
            return storage.read_text(storage.resolve(folder.name, filename))
        except ApiError:
            raise NotFound("That configuration version no longer exists")

    def normalize(self, text):
        from business.backups.services import normalize
        return normalize(text)


class SystemClock:
    def now(self):
        return timezone.now()
