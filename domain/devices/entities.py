"""Devices - entities: what a device IS, independent of how it is stored or shown."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Device:
    """A switch / router / OLT backed up over SSH. `password` and `secret` hold ENCRYPTED values only."""
    ip: str
    device_type: str
    name: str = ""
    port: int = 22
    username: str = ""
    password: str = ""                 # encrypted (SecretBox); "" = none saved
    secret: str = ""                   # encrypted enable password; "" = none saved
    command: str = ""
    last_status: str = ""
    last_run: Optional[datetime] = None
    schedule_override: bool = False
    schedule_days: str = "1,15"
    schedule_time: str = "02:00"
    maintenance_until: Optional[datetime] = None
    maintenance_reason: str = ""
    created_at: Optional[datetime] = None
    created_by_id: Optional[int] = None
    created_by_name: str = ""
    id: Optional[int] = None

    @property
    def has_password(self):
        return bool(self.password)

    @property
    def has_secret(self):
        return bool(self.secret)

    @property
    def label(self):
        """How audit lines name the device: "core-sw-1 (10.0.0.1)"."""
        return f"{self.name or self.ip} ({self.ip})"

    def apply(self, data, box):
        """Copy validated input (DeviceInput) onto the device, encrypting any typed password."""
        self.name, self.ip, self.device_type = data.name, data.ip, data.device_type
        self.username, self.command, self.port = data.username, data.command, data.port
        if data.password is not None:
            self.password = box.encrypt(data.password)
        if data.secret is not None:
            self.secret = box.encrypt(data.secret)
        return self

    def moved_from(self, data):
        """True when the input points this device at another address or SSH port."""
        return data.ip != self.ip or data.port != self.port

    def in_maintenance(self, now):
        """True while a scheduled maintenance window is active."""
        return bool(self.maintenance_until and self.maintenance_until > now)


@dataclass(frozen=True)
class DeviceInput:
    """A new or edited device as typed in the form, after validation (domain.devices.rules.validate).
    password / secret are None when nothing was typed (keep the saved one)."""
    name: str
    ip: str
    device_type: str
    username: str
    command: str
    port: int = 22
    password: Optional[str] = None
    secret: Optional[str] = None

    def with_address(self, ip, name):
        return DeviceInput(name=name, ip=ip, device_type=self.device_type, username=self.username,
                           command=self.command, port=self.port, password=self.password, secret=self.secret)


@dataclass(frozen=True)
class SavedLogin:
    """A username + encrypted password already stored on some device, reused for others."""
    credential_id: int
    username: str
    password: str                      # encrypted


@dataclass
class CredentialGroup:
    """Devices that share one login profile (the plain password never leaves the server)."""
    credential_id: int
    username: str
    devices: list = field(default_factory=list)       # [{"id", "name", "ip"}]

    @property
    def count(self):
        return len(self.devices)


@dataclass(frozen=True)
class ImportResult:
    created: list                      # [Device]
    skipped: list                      # [{"ip", "reason"}]
