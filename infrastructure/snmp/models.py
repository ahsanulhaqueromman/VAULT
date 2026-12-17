from django.db import models
from django.utils import timezone


class SnmpProfile(models.Model):
    """Reusable SNMPv2c credential profile. `community` holds Fernet-encrypted text."""
    name = models.CharField(max_length=80, unique=True)
    community = models.TextField(help_text="Fernet-encrypted")
    port = models.PositiveSmallIntegerField(default=161)
    timeout_s = models.PositiveSmallIntegerField(default=3)
    retries = models.PositiveSmallIntegerField(default=1)
    is_default = models.BooleanField(default=False)
    notes = models.CharField(max_length=250, blank=True, default="")
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-is_default", "name", "id"]

    def __str__(self):
        return self.name


class DeviceSnmp(models.Model):
    """Per-device SNMPv2c configuration, cached inventory snapshot and unexpected-reboot state."""
    device = models.OneToOneField("devices.Device", on_delete=models.CASCADE, related_name="snmp")
    enabled = models.BooleanField(default=True)
    profile = models.ForeignKey(
        SnmpProfile, null=True, blank=True, on_delete=models.SET_NULL, related_name="devices"
    )
    community_override = models.TextField(blank=True, default="", help_text="Fernet-encrypted")
    port_override = models.PositiveSmallIntegerField(null=True, blank=True)
    sys_name = models.CharField(max_length=255, blank=True, default="")
    sys_descr = models.TextField(blank=True, default="")
    sys_object_id = models.CharField(max_length=128, blank=True, default="")
    sys_location = models.CharField(max_length=255, blank=True, default="")
    sys_contact = models.CharField(max_length=255, blank=True, default="")
    model_name = models.CharField(max_length=160, blank=True, default="")
    serial_number = models.CharField(max_length=120, blank=True, default="")
    os_version = models.CharField(max_length=160, blank=True, default="")
    uptime_cs = models.BigIntegerField(null=True, blank=True)
    last_poll_at = models.DateTimeField(null=True, blank=True)
    last_status = models.CharField(max_length=16, blank=True, default="")
    last_error = models.CharField(max_length=255, blank=True, default="")
    port_count = models.PositiveSmallIntegerField(default=0)
    ports_up = models.PositiveSmallIntegerField(default=0)
    psu_total = models.PositiveSmallIntegerField(default=0)
    psu_on = models.PositiveSmallIntegerField(default=0)
    psu_detail = models.CharField(max_length=255, blank=True, default="")
    cpu_percent = models.PositiveSmallIntegerField(null=True, blank=True)
    temperature_c = models.SmallIntegerField(null=True, blank=True)
    temperature_detail = models.CharField(max_length=255, blank=True, default="")
    psu_alert_open = models.BooleanField(default=False, db_index=True)
    cpu_alert_open = models.BooleanField(default=False, db_index=True)
    temp_alert_open = models.BooleanField(default=False, db_index=True)
    reboot_detected_at = models.DateTimeField(null=True, blank=True, db_index=True)
    reboot_prev_uptime_cs = models.BigIntegerField(null=True, blank=True)
    reboot_ack_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["device_id"]

    def __str__(self):
        return f"SNMP({self.device_id})"
