from django.db import models
from django.utils import timezone


class PingHistory(models.Model):
    """One round of the background ping monitor (feeds the Dashboard uptime graph, kept 7 days)."""
    ts = models.DateTimeField(default=timezone.now, db_index=True)
    total = models.PositiveIntegerField()
    up = models.PositiveIntegerField()
    avg_ms = models.FloatField(null=True, blank=True)

    class Meta:
        ordering = ["id"]


class PowerStatus(models.Model):
    """Last SNMP power supply check of one device (the Power column on Device Inventory)."""
    device = models.OneToOneField("devices.Device", on_delete=models.CASCADE, primary_key=True,
                                  related_name="power_status")
    status = models.CharField(max_length=10, default="unknown")   # ok / fault / unknown (domain.monitoring.power)
    ok = models.PositiveSmallIntegerField(default=0)
    fault = models.PositiveSmallIntegerField(default=0)
    absent = models.PositiveSmallIntegerField(default=0)
    total = models.PositiveSmallIntegerField(default=0)
    expected = models.PositiveSmallIntegerField(default=0)        # most supplies ever seen fitted
    psus = models.JSONField(default=list, blank=True)              # [{name, state}]
    source = models.CharField(max_length=20, blank=True)            # which MIB answered
    error = models.CharField(max_length=200, blank=True)            # why the last check gave no answer
    checked_at = models.DateTimeField(default=timezone.now)
    changed_at = models.DateTimeField(default=timezone.now)         # when status last changed
