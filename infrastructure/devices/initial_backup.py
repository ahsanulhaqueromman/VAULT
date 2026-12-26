"""InitialBackup port: hands added and edited devices to the backup job runner (infrastructure/backups/backup_jobs.py),
as Device entities read through the DeviceDirectory (queries.py)."""
from infrastructure.devices import queries


class JobRunnerInitialBackup:
    def start(self, device_ids, started_by, *, edited=False):
        from infrastructure.backups.backup_jobs import start_job     # imported late: no import cycle at start-up
        devices = [d for d in queries.devices_with_pks(device_ids) if d.backup_enabled]
        reason = "device-edited" if edited else "device-added"
        return start_job(devices, reason=reason, started_by=started_by) if devices else None
