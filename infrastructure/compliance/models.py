"""Tables of the compliance feature: rules, the last check of every device, approved baselines."""
from django.db import models
from django.utils import timezone


class ComplianceRule(models.Model):
    name = models.CharField(max_length=120, unique=True)
    pattern = models.CharField(max_length=300)
    kind = models.CharField(max_length=10, default="present")           # present | absent
    severity = models.CharField(max_length=10, default="warning")       # critical | warning | info
    device_types = models.JSONField(default=list, blank=True)           # [] = every device
    description = models.CharField(max_length=500, blank=True)
    enabled = models.BooleanField(default=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class ComplianceResult(models.Model):
    """The newest check of one device (replaced on every check)."""
    device_id = models.IntegerField(primary_key=True)
    checked_at = models.DateTimeField(default=timezone.now)
    filename = models.CharField(max_length=500)
    status = models.CharField(max_length=10, db_index=True)
    findings = models.JSONField(default=list)
    baseline = models.CharField(max_length=500, blank=True)
    drift_added = models.PositiveIntegerField(default=0)
    drift_removed = models.PositiveIntegerField(default=0)


class ConfigBaseline(models.Model):
    """The approved (golden) version of one device's configuration."""
    device_id = models.IntegerField(primary_key=True)
    filename = models.CharField(max_length=500)
    approved_by = models.CharField(max_length=150)
    approved_at = models.DateTimeField(default=timezone.now)
    note = models.CharField(max_length=200, blank=True)
