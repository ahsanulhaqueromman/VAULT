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


class DeviceUptimeDay(models.Model):
    """Daily ICMP rollup per device (kept 90 days) for per-device SLA % and latency sparklines."""
    device_id = models.BigIntegerField(db_index=True)
    day = models.DateField(db_index=True)
    checks = models.PositiveIntegerField(default=0)
    up_checks = models.PositiveIntegerField(default=0)
    rtt_sum = models.FloatField(default=0.0)
    rtt_count = models.PositiveIntegerField(default=0)
    max_ms = models.FloatField(null=True, blank=True)

    class Meta:
        unique_together = [("device_id", "day")]
        ordering = ["day"]


class DeviceOutage(models.Model):
    """Confirmed outage interval per device (opened on 2-strike down, closed on recovery; kept 90 days)."""
    device_id = models.BigIntegerField(db_index=True)
    started_at = models.DateTimeField(db_index=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    duration_s = models.PositiveIntegerField(null=True, blank=True)
    source = models.CharField(max_length=20, default="monitor")
    maintenance = models.BooleanField(default=False)

    class Meta:
        ordering = ["-started_at"]
