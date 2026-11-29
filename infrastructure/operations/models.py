"""Tables of the operations feature: show-command runs (one row per device result) and device health."""
from django.db import models
from django.utils import timezone


class CommandJob(models.Model):
    id = models.CharField(max_length=12, primary_key=True)
    kind = models.CharField(max_length=10, default="show")
    started_by = models.CharField(max_length=150, blank=True)
    commands = models.JSONField(default=list)
    device_ids = models.JSONField(default=list)
    total = models.PositiveIntegerField(default=0)
    created = models.DateTimeField(default=timezone.now, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created"]


class CommandResult(models.Model):
    """One device's outputs in a run; written by the worker that finished it (no shared row to race on)."""
    job = models.ForeignKey(CommandJob, on_delete=models.CASCADE, related_name="results")
    device_id = models.IntegerField()
    name = models.CharField(max_length=100, blank=True)
    ip = models.CharField(max_length=253)
    ok = models.BooleanField(default=False)
    error = models.TextField(blank=True)
    outputs = models.JSONField(default=list)
    finished_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["id"]


class HealthReading(models.Model):
    """The newest CPU / power-supply reading of one device."""
    device_id = models.IntegerField(primary_key=True)
    checked_at = models.DateTimeField(default=timezone.now)
    cpu = models.FloatField(null=True, blank=True)
    psus = models.JSONField(default=list)
    status = models.CharField(max_length=12, db_index=True)
    error = models.TextField(blank=True)
