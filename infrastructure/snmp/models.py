from django.db import models
from django.contrib.postgres.indexes import GistIndex, OpClass
from django.db.models.functions import Cast
from django.utils import timezone


class SnmpProfile(models.Model):
    """Reusable SNMPv2c / SNMPv3 credential profile. Secrets hold Fernet-encrypted text."""
    live_generation = models.BigIntegerField(default=0, editable=False)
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
    # Private publication fence (latest-start attempt) and authority of address
    # absence. Existing rows have no verified family completeness until repolled.
    poll_token = models.CharField(max_length=32, blank=True, default="", editable=False)
    poll_scope_valid = models.BooleanField(default=True, editable=False)
    ip_v4_complete = models.BooleanField(default=False, editable=False)
    ip_v6_complete = models.BooleanField(default=False, editable=False)
    ip_authority_incomplete = models.BooleanField(default=True, editable=False)
    ip_snapshot_context = models.CharField(max_length=128, blank=True, default="", editable=False)
    failed_since = models.DateTimeField(null=True, blank=True)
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
    address_status = models.CharField(max_length=16, default="unknown")
    source = models.CharField(max_length=16)
    if_index = models.PositiveIntegerField()
    interface = models.CharField(max_length=120)
    description = models.CharField(max_length=255, blank=True)
    state = models.CharField(max_length=16)
    aggregate = models.CharField(max_length=120, blank=True)
    member_count = models.PositiveIntegerField(default=0)
    members = models.JSONField(default=list)
    polled_at = models.DateTimeField()

    port_key = models.CharField(max_length=120, blank=True)

    class Meta:
        indexes = [
            models.Index(Cast("address", models.GenericIPAddressField()), name="snmp_addr_inet_idx"),
            models.Index(fields=["agent", "context", "if_index", "-polled_at"], name="snmp_agent_port_poll_idx"),
        ]
        constraints = [models.UniqueConstraint(fields=["device", "context", "address", "if_index"], name="unique_snmp_port_ip")]


class RouteSnapshot(models.Model):
    """One current routing snapshot per source for a device."""
    device = models.ForeignKey("devices.Device", on_delete=models.CASCADE, related_name="route_snapshots")
    source = models.CharField(max_length=8)
    index_version = models.PositiveSmallIntegerField(default=0)
    device_ip = models.CharField(max_length=253)
    context = models.CharField(max_length=128, blank=True)
    captured_at = models.DateTimeField()
    checked_at = models.DateTimeField()
    status = models.CharField(max_length=24)
    folder = models.CharField(max_length=100, blank=True)
    file = models.CharField(max_length=300, blank=True)
    class Meta:
        constraints = [models.UniqueConstraint(fields=["device","source"], name="unique_route_snapshot_source")]


class RouteEntry(models.Model):
    """Canonical indexed route, separate from assigned interface addresses."""
    snapshot = models.ForeignKey(RouteSnapshot, on_delete=models.CASCADE, related_name="entries")
    prefix = models.CharField(max_length=49)
    prefix_length = models.PositiveSmallIntegerField()
    family = models.PositiveSmallIntegerField()
    start = models.DecimalField(max_digits=39, decimal_places=0)
    end = models.DecimalField(max_digits=39, decimal_places=0)
    protocol = models.CharField(max_length=40)
    context = models.CharField(max_length=128, blank=True)
    interface = models.CharField(max_length=120, blank=True)
    next_hop = models.CharField(max_length=45, blank=True)
    description = models.CharField(max_length=255, blank=True)
    route_key = models.CharField(max_length=512, blank=True)
    details = models.JSONField(default=dict)
    ownership = models.CharField(max_length=12, blank=True, db_index=True)
    fixed_bits = models.BigIntegerField(null=True)
    port_key = models.CharField(max_length=120, blank=True)

    class Meta:
        indexes = [GistIndex(OpClass(Cast("prefix", models.GenericIPAddressField()), name="inet_ops"), name="route_prefix_gist"),
                   models.Index(fields=["family","start"], name="route_family_start"),
                   models.Index(fields=["family","end"], name="route_family_end"),
                   models.Index(fields=["snapshot","prefix","context","protocol"], name="route_snapshot_prefix")]


class IpAnalysis(models.Model):
    """Last successful automatic fleet comparison, independent of HTTP sessions."""
    generation = models.TextField(default="", editable=False)
    coverage = models.JSONField(default=dict, editable=False)
    analyzed_at = models.DateTimeField()
    total = models.PositiveIntegerField()
    priority = models.PositiveIntegerField()
    confirmed = models.PositiveIntegerField()
    pending = models.BooleanField(default=False)


class IpConflict(models.Model):
    """Current automatic findings. Member details are read from the current evidence."""
    address = models.CharField(max_length=45)
    context = models.CharField(max_length=128, blank=True)
    scope = models.CharField(max_length=160, blank=True)
    risk = models.CharField(max_length=12, db_index=True)
    agents = models.PositiveIntegerField()
    assignments = models.PositiveIntegerField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["address","context","scope"],name="unique_ip_conflict")]


class IpConflictHistory(models.Model):
    """Last observed conflict for each address and routing scope, independent of active alerts."""
    address = models.CharField(max_length=45)
    context = models.CharField(max_length=128, blank=True)
    scope = models.CharField(max_length=160, blank=True)
    last_seen = models.DateTimeField(db_index=True)
    resolved_at = models.DateTimeField(null=True)
    risk = models.CharField(max_length=12)
    members = models.JSONField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["address", "context", "scope"], name="unique_ip_conflict_history")
        ]


class IpConflictIgnore(models.Model):
    """An intentional address shared by exactly two inventory devices."""
    address = models.CharField(max_length=45)
    context = models.CharField(max_length=128, blank=True)
    first = models.ForeignKey("devices.Device", on_delete=models.CASCADE, related_name="+")
    second = models.ForeignKey("devices.Device", on_delete=models.CASCADE, related_name="+")
    first_ip = models.CharField(max_length=253)
    second_ip = models.CharField(max_length=253)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(first__lt=models.F("second")), name="ordered_ip_ignore_pair"),
            models.UniqueConstraint(fields=["address", "context", "first", "second"], name="unique_ip_ignore_pair"),
        ]
