"""Django / Netmiko adapters for the operations ports (domain/operations/ports.py)."""
import secrets
from datetime import timedelta

from django.db import close_old_connections
from django.utils import timezone

from domain.operations.health import HealthReading
from domain.shared.errors import OperationFailed
from infrastructure.devices.models import Device
from infrastructure.operations import models

KEEP_RUNS = 200            # newest show-command runs kept
KEEP_DAYS = 30


class DjangoInventory:
    def devices(self, ids=None):
        rows = Device.objects.order_by("id")
        if ids is not None:
            rows = rows.filter(pk__in=list(ids))
        return list(rows.values_list("id", "name", "ip", "device_type"))


class NetmikoShell:
    """Runs read-only commands with the backup engine's SSH session (netguard, pinned host keys, allow-list)."""

    def run(self, device_id, commands):
        from data_access.backups import ssh_client
        close_old_connections()
        device = Device.objects.filter(pk=device_id).first()
        if device is None:
            raise OperationFailed("The device was deleted")
        try:
            return ssh_client.run_commands(device, commands)
        except Exception as exc:
            raise OperationFailed(ssh_client.explain_failure(exc, device))
        finally:
            close_old_connections()


class DjangoJobStore:
    def create(self, kind, started_by, commands, device_ids):
        cutoff = timezone.now() - timedelta(days=KEEP_DAYS)
        models.CommandJob.objects.filter(created__lt=cutoff).delete()
        stale = models.CommandJob.objects.values_list("id", flat=True)[KEEP_RUNS:]
        models.CommandJob.objects.filter(id__in=list(stale)).delete()
        job = models.CommandJob.objects.create(id=secrets.token_hex(6), kind=kind, started_by=started_by[:150],
                                               commands=list(commands), device_ids=list(device_ids),
                                               total=len(device_ids))
        return job.id

    def add_result(self, job_id, result):
        close_old_connections()
        models.CommandResult.objects.create(job_id=job_id, device_id=result["device_id"],
                                            name=(result.get("name") or "")[:100], ip=result["ip"],
                                            ok=result["ok"], error=result.get("error", ""),
                                            outputs=result.get("outputs", []))

    def finish(self, job_id):
        models.CommandJob.objects.filter(pk=job_id).update(finished_at=timezone.now())

    @staticmethod
    def _summary(job, done):
        return {"id": job.id, "kind": job.kind, "started_by": job.started_by, "commands": job.commands,
                "total": job.total, "done": done, "finished": job.finished_at is not None,
                "created": job.created, "finished_at": job.finished_at}

    def get(self, job_id):
        job = models.CommandJob.objects.filter(pk=str(job_id)[:12]).first()
        if not job:
            return None
        results = [{"device_id": r.device_id, "name": r.name, "ip": r.ip, "ok": r.ok, "error": r.error,
                    "outputs": r.outputs} for r in job.results.all()]
        return {**self._summary(job, len(results)), "results": results}

    def recent(self, limit):
        from django.db.models import Count, Q
        jobs = models.CommandJob.objects.annotate(done=Count("results"),
                                                  failed=Count("results", filter=Q(results__ok=False)))[:limit]
        return [{**self._summary(j, j.done), "failed": j.failed} for j in jobs]


class DjangoHealthStore:
    def save(self, r):
        close_old_connections()
        models.HealthReading.objects.update_or_create(device_id=r.device_id, defaults=dict(
            checked_at=r.checked_at, cpu=r.cpu, psus=r.psus, status=r.status, error=r.error[:1000]))

    def all(self):
        models.HealthReading.objects.exclude(device_id__in=Device.objects.values("id")).delete()
        return [HealthReading(r.device_id, r.checked_at, r.cpu, r.psus, r.status, r.error)
                for r in models.HealthReading.objects.all()]
