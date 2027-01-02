from django.conf import settings
from django.db import models
from django.utils import timezone


class Device(models.Model):
    """A switch / router / OLT that is backed up over SSH. `password` and `secret` hold Fernet-encrypted text,
    written and read through the SecretBox port (infrastructure/shared/secret_box.py)."""
    name = models.CharField(max_length=100, blank=True)
    ip = models.CharField("IP or hostname", max_length=253, unique=True)
    device_type = models.CharField(max_length=40)
    port = models.PositiveIntegerField(default=22)
    username = models.CharField(max_length=150, blank=True)
    password = models.TextField(blank=True, help_text="Fernet-encrypted")
    secret = models.TextField("enable password", blank=True, help_text="Fernet-encrypted")
    command = models.CharField("custom command", max_length=500, blank=True)
    backup_enabled = models.BooleanField(default=True)
    last_status = models.CharField(max_length=20, blank=True)
    last_run = models.DateTimeField(null=True, blank=True)
    maintenance_until = models.DateTimeField(null=True, blank=True, db_index=True)
    # One reading time per device avoids rewriting every port after unchanged sweeps.
    ports_polled_at = models.DateTimeField(null=True, blank=True)
    schedule_override = models.BooleanField(default=False)
    schedule_days = models.CharField(max_length=100, default="1,15")
    live_generation = models.BigIntegerField(default=0, editable=False)
    schedule_time = models.CharField(max_length=5, default="02:00")
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="created_devices")

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return self.name or self.ip


class Favourite(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    device = models.ForeignKey(Device, on_delete=models.CASCADE)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "device"], name="unique_favourite_device")]


class Replacement(models.Model):
    device = models.ForeignKey(Device, on_delete=models.CASCADE)
    ip = models.CharField(max_length=255)
    previous = models.CharField(max_length=120)
    current = models.CharField(max_length=120)
    detected_at = models.DateTimeField(default=timezone.now)
    acknowledged_at = models.DateTimeField(null=True)
    snapshot_at = models.DateTimeField(null=True)
    dispatch = models.CharField(max_length=16, default="pending")


class PortReading(models.Model):
    device = models.ForeignKey(Device, on_delete=models.CASCADE)
    index = models.PositiveBigIntegerField()
    name = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    admin = models.CharField(max_length=32)
    oper = models.CharField(max_length=32)
    rx = models.FloatField(null=True)
    rx_at = models.DateTimeField(null=True)
    polled_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["device", "index"], name="unique_device_port")]
