from django.db import models
from django.utils import timezone


class CommandEvent(models.Model):
    """One thing a user did on a network device, read from the device's syslog: a command, a configuration
    change, a login or a logout. Written only by the syslog receiver (manage.py syslog_receive)."""
    KIND_CHOICES = [("command", "Command"), ("change", "Change"), ("login", "Login"), ("logout", "Logout"),
                    ("login-failed", "Failed login")]
    received_at = models.DateTimeField(default=timezone.now, db_index=True)
    device_ip = models.CharField(max_length=45)          # the device that sent the message
    username = models.CharField(max_length=64)
    source_ip = models.CharField(max_length=64, blank=True, default="")   # where the user connected from
    kind = models.CharField(max_length=16, choices=KIND_CHOICES)
    command = models.CharField(max_length=1000, blank=True, default="")
    result = models.CharField(max_length=32, blank=True, default="")
    vendor = models.CharField(max_length=16, blank=True, default="")

    class Meta:
        ordering = ["-received_at", "-id"]
        indexes = [models.Index(fields=["device_ip", "received_at"], name="cmdlog_device_time"),
                   models.Index(fields=["username", "received_at"], name="cmdlog_user_time")]


class SyslogSource(models.Model):
    """Every device that sends syslog to VAULT: how many messages arrived and how many were user actions.
    The last message that was not recognised is kept so a new device type can be checked."""
    ip = models.CharField(max_length=45, unique=True)
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    received = models.PositiveBigIntegerField(default=0)
    recognized = models.PositiveBigIntegerField(default=0)
    last_unrecognized = models.CharField(max_length=500, blank=True, default="")
    hostname = models.CharField(max_length=64, blank=True, default="")   # as the device writes it in its messages


class HardwareAlarm(models.Model):
    """A power supply, fan, temperature or CPU alarm a device wrote in its own syslog
    (domain/commandlog/hardware_alarms.py). Open while cleared_at is empty: the device's next "fine again" message
    closes it (cleared_by ""), or an administrator dismisses it (cleared_by = that user). A repeat of an open alarm
    only moves last_at and count, so one fault is one alarm (and a silenced one stays silent)."""
    KIND_CHOICES = [("power", "Power supply"), ("fan", "Fan"), ("temperature", "Temperature"),
                    ("optical", "Optical power"), ("cpu", "CPU")]
    device_ip = models.CharField(max_length=45)
    kind = models.CharField(max_length=16, choices=KIND_CHOICES)
    part = models.CharField(max_length=32, blank=True, default="")        # "P0", "PWR1", "2"; "" = none named
    text = models.CharField(max_length=300, blank=True, default="")       # the newest message about it
    first_at = models.DateTimeField(default=timezone.now)
    last_at = models.DateTimeField(default=timezone.now)
    count = models.PositiveIntegerField(default=1)
    cleared_at = models.DateTimeField(null=True, blank=True)
    cleared_by = models.CharField(max_length=150, blank=True, default="")
    # Silenced: the alarm stops ringing (popup and sound) on every screen but stays open until it clears.
    silenced_at = models.DateTimeField(null=True, blank=True)
    silenced_by = models.CharField(max_length=150, blank=True, default="")

    class Meta:
        ordering = ["-last_at", "-id"]
        indexes = [models.Index(fields=["cleared_at"], name="hwalarm_open"),
                   models.Index(fields=["device_ip", "kind"], name="hwalarm_device_kind")]


class BreakGlassLogin(models.Model):
    """A device login with no RADIUS Access-Accept: a local account was used (domain/commandlog/break_glass.py).
    Open until an administrator acknowledges it."""
    event_id = models.BigIntegerField(unique=True)          # the CommandEvent (kind "login") it was found from
    device_ip = models.CharField(max_length=45)
    username = models.CharField(max_length=64)
    source_ip = models.CharField(max_length=64, blank=True, default="")
    at = models.DateTimeField()                            # when the device reported the login
    found_at = models.DateTimeField(default=timezone.now)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    acknowledged_by = models.CharField(max_length=150, blank=True, default="")

    class Meta:
        ordering = ["-at", "-id"]
        indexes = [models.Index(fields=["acknowledged_at"], name="breakglass_open")]


class ReceiverState(models.Model):
    """One row (id=1): the syslog receiver's heartbeat, so the page can say whether it is running."""
    started_at = models.DateTimeField(null=True, blank=True)
    heartbeat = models.DateTimeField(null=True, blank=True)
    port = models.PositiveIntegerField(default=514)
    rejected = models.PositiveBigIntegerField(default=0)     # messages from addresses that are not devices
    rejected_last_ip = models.CharField(max_length=45, blank=True, default="")
    rejected_at = models.DateTimeField(null=True, blank=True)   # when the newest refused message came
    dropped = models.PositiveBigIntegerField(default=0)      # over the per-device rate limit
