from django.db import models
from django.utils import timezone


class SnmpProfile(models.Model):
    """Reusable SNMPv2c / SNMPv3 credential profile. Secrets hold Fernet-encrypted text."""
    name = models.CharField(max_length=80, unique=True)
    version = models.CharField(max_length=8, default="v2c")
    community = models.TextField(blank=True, default="", help_text="Fernet-encrypted")
    sec_level = models.CharField(max_length=16, default="authPriv")
    username = models.CharField(max_length=128, blank=True, default="")
    auth_protocol = models.CharField(max_length=16, default="SHA-256")
    auth_password = models.TextField(blank=True, default="", help_text="Fernet-encrypted")
    priv_protocol = models.CharField(max_length=16, default="AES")
    priv_password = models.TextField(blank=True, default="", help_text="Fernet-encrypted")
    context_name = models.CharField(max_length=128, blank=True, default="")
    port = models.PositiveIntegerField(default=161)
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
    """Per-device SNMPv2c/v3 configuration, cached inventory snapshot and unexpected-reboot state."""
    device = models.OneToOneField("devices.Device", on_delete=models.CASCADE, related_name="snmp")
    enabled = models.BooleanField(default=True)
    profile = models.ForeignKey(
        SnmpProfile, null=True, blank=True, on_delete=models.SET_NULL, related_name="devices"
    )
    community_override = models.TextField(blank=True, default="", help_text="Fernet-encrypted")
    port_override = models.PositiveIntegerField(null=True, blank=True)
    version_override = models.CharField(max_length=8, blank=True, default="")
    sec_level_override = models.CharField(max_length=16, blank=True, default="")
    username_override = models.CharField(max_length=128, blank=True, default="")
    auth_protocol_override = models.CharField(max_length=16, blank=True, default="")
    auth_password_override = models.TextField(blank=True, default="", help_text="Fernet-encrypted")
    priv_protocol_override = models.CharField(max_length=16, blank=True, default="")
    priv_password_override = models.TextField(blank=True, default="", help_text="Fernet-encrypted")
    context_override = models.CharField(max_length=128, blank=True, default="")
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
    port_count = models.PositiveIntegerField(default=0)
    ports_up = models.PositiveIntegerField(default=0)
    ports_other = models.PositiveIntegerField(default=0)
    psu_total = models.PositiveSmallIntegerField(default=0)
    psu_on = models.PositiveSmallIntegerField(default=0)
    psu_detail = models.CharField(max_length=255, blank=True, default="")
    slot_total = models.PositiveSmallIntegerField(default=0)
    slot_on = models.PositiveSmallIntegerField(default=0)
    slot_detail = models.CharField(max_length=512, blank=True, default="")
    stack_inventory = models.JSONField(default=dict, blank=True)
    cpu_percent = models.PositiveSmallIntegerField(null=True, blank=True)
    temperature_c = models.SmallIntegerField(null=True, blank=True)
    temperature_detail = models.CharField(max_length=255, blank=True, default="")
    psu_alert_open = models.BooleanField(default=False, db_index=True)
    slot_alert_open = models.BooleanField(default=False, db_index=True)
    cpu_alert_open = models.BooleanField(default=False, db_index=True)
    temp_alert_open = models.BooleanField(default=False, db_index=True)
    reboot_detected_at = models.DateTimeField(null=True, blank=True, db_index=True)
    reboot_prev_uptime_cs = models.BigIntegerField(null=True, blank=True)
    reboot_ack_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["device_id"]

    def __str__(self):
        return f"SNMP({self.device_id})"


class SnmpAddress(models.Model):
    """One IP-MIB row in the device's most recent inventory poll."""
    device = models.ForeignKey("devices.Device", on_delete=models.CASCADE)
    device_ip = models.CharField(max_length=253)
    agent = models.CharField(max_length=45)
    context = models.CharField(max_length=128, blank=True)
    address = models.CharField(max_length=45, db_index=True)
    prefix_length = models.PositiveSmallIntegerField(null=True)
    source = models.CharField(max_length=16)
    if_index = models.PositiveIntegerField()
    interface = models.CharField(max_length=120)
    description = models.CharField(max_length=255, blank=True)
    state = models.CharField(max_length=16)
    aggregate = models.CharField(max_length=120, blank=True)
    member_count = models.PositiveIntegerField(default=0)
    members = models.JSONField(default=list)
    polled_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["device", "context", "address", "if_index"], name="unique_snmp_port_ip")]
