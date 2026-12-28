from django.db import models
from django.db.models.functions import Upper
from django.utils import timezone


class Status(models.TextChoices):
    SUCCESS = "SUCCESS", "Saved a new backup"
    UNCHANGED = "UNCHANGED", "No change since last backup"
    FAILED = "FAILED", "Failed"


class BackupLog(models.Model):
    """One line of the Logs tab: the result of one device backup."""
    ts = models.DateTimeField(default=timezone.now, db_index=True)
    ip = models.CharField(max_length=253)
    name = models.CharField(max_length=100, blank=True)
    status = models.CharField(max_length=20, choices=Status.choices)
    message = models.TextField(blank=True)

    class Meta:
        ordering = ["-id"]
        # 20,000 devices write 20,000 lines a night: newest line per device / per name, and failures by time
        indexes = [models.Index(fields=["ip", "id"], name="backuplog_ip_id"),
                   models.Index(fields=["name", "id"], name="backuplog_name_id"),
                   models.Index(Upper("name"), "id", name="backuplog_upper_name_id"),
                   models.Index(fields=["status", "ts"], name="backuplog_status_ts")]

    def __str__(self):
        return f"{self.ts:%Y-%m-%d %H:%M} {self.ip} {self.status}"


class BackupJob(models.Model):
    """Progress of one 'back up these devices' run. Stored in the database so every process can see it."""
    id = models.CharField(max_length=8, primary_key=True)
    total = models.PositiveIntegerField()
    done = models.PositiveIntegerField(default=0)
    finished = models.BooleanField(default=False)
    results = models.JSONField(default=list)
    # Persist the intended workload so unfinished devices can be recovered after a crash.
    device_ids = models.JSONField(default=list)
    reason = models.CharField(max_length=40, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    # Backup Jobs page: how long the run took and who started it ("" = the scheduler / system).
    finished_at = models.DateTimeField(null=True, blank=True)
    started_by = models.CharField(max_length=150, blank=True, default="")
    # Small summary written when the job ends (counts, average time, failed devices), so the Backup Jobs
    # page never has to re-read every device result of every job (domain/backups/job_summary.py summarize()).
    summary = models.JSONField(default=dict, blank=True)


class ConfigChange(models.Model):
    """A backup that saved a changed configuration, waiting for someone to look at the diff
    (domain/backups/change_alert.py). Shown in the bell and on the Dashboard until reviewed."""
    ip = models.CharField(max_length=253)
    name = models.CharField(max_length=100)                    # the backup folder (device)
    file = models.CharField(max_length=300)                    # the new version, relative to the folder
    previous = models.CharField(max_length=300)                # the version before it
    added = models.PositiveIntegerField(default=0)             # lines, compared masked
    removed = models.PositiveIntegerField(default=0)
    changed_by = models.CharField(max_length=300, blank=True, default="")   # users the Session Log saw change it
    at = models.DateTimeField(default=timezone.now)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    reviewed_by = models.CharField(max_length=150, blank=True, default="")

    class Meta:
        ordering = ["-at", "-id"]
        indexes = [models.Index(fields=["reviewed_at"], name="cfgchange_open")]


class RecoveryPoint(models.Model):
    """Exact snapshot referenced by the device's latest successful collection."""
    device = models.OneToOneField("devices.Device", primary_key=True, on_delete=models.CASCADE)
    ip = models.CharField(max_length=253)
    folder = models.CharField(max_length=100)
    file = models.CharField(max_length=300)
    collected_at = models.DateTimeField()
    captured_at = models.DateTimeField()
    checked_at = models.DateTimeField(null=True, db_index=True)
    state = models.CharField(max_length=16, default="unknown")

    class Meta:
        indexes = [models.Index(Upper("folder"), name="recovery_upper_folder")]
