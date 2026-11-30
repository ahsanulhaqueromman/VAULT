"""InitialBackup port: hands new devices to the backup job runner (infrastructure/backups/backup_jobs.py),
as Device entities read through the DeviceDirectory (queries.py)."""
from infrastructure.devices import queries


class JobRunnerInitialBackup:
    def start(self, device_ids, started_by):
        from infrastructure.backups.backup_jobs import start_job     # imported late: no import cycle at start-up
        devices = queries.devices_with_pks(device_ids)
        return start_job(devices, reason="device-added", started_by=started_by) if devices else None
