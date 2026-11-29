"""InitialBackup port: hands new devices to the backup job runner.

The runner (business/backups/backup_jobs.py) is not migrated yet and works on Device rows, so this adapter
loads them by id. When backups move to the clean layers, only this file changes."""
from infrastructure.devices.models import Device as DeviceRow


class JobRunnerInitialBackup:
    def start(self, device_ids, started_by):
        from business.backups.backup_jobs import start_job     # imported late: no import cycle at start-up
        rows = list(DeviceRow.objects.filter(pk__in=device_ids).order_by("id"))
        return start_job(rows, reason="device-added", started_by=started_by) if rows else None
