"""SNMPv2c & SNMPv3 domain entities: profiles, per-device config/snapshots, live interfaces and neighbors."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from domain.snmp.ip_inventory import AddressInventory


@dataclass
class SnmpProfile:
    """Reusable SNMPv2c / SNMPv3 credential profile. Secrets are Fernet-encrypted at rest."""
    id: Optional[int]
    name: str
    community: str = ""                 # encrypted (SecretBox); "" = unset
    port: int = 161
    timeout_s: int = 3
    retries: int = 1
    is_default: bool = False
    notes: str = ""
    created_at: Optional[datetime] = None
    device_count: int = 0
    version: str = "v2c"                # "v2c" | "v3"
    sec_level: str = "authPriv"         # "noAuthNoPriv" | "authNoPriv" | "authPriv"
    username: str = ""
    auth_protocol: str = "SHA-256"      # "SHA" | "SHA-224" | "SHA-256" | "SHA-384" | "SHA-512" | "MD5"
    auth_password: str = ""             # encrypted (SecretBox); "" = unset
    priv_protocol: str = "AES"          # "AES" | "AES-192" | "AES-256" | "DES"
    priv_password: str = ""             # encrypted (SecretBox); "" = unset
    context_name: str = ""

    @property
    def has_community(self):
        return bool(self.community)

    @property
    def has_auth_password(self):
        return bool(self.auth_password)

    @property
    def has_priv_password(self):
        return bool(self.priv_password)


@dataclass
class DeviceSnmp:
    """Per-device SNMPv2c/v3 configuration, cached inventory snapshot and reboot state."""
    device_id: int
    enabled: bool = True
    profile_id: Optional[int] = None
    profile_name: str = ""
    community_override: str = ""        # encrypted (SecretBox); "" = inherit profile
    port_override: Optional[int] = None
    sys_name: str = ""
    sys_descr: str = ""
    sys_object_id: str = ""
    sys_location: str = ""
    sys_contact: str = ""
    model_name: str = ""
    serial_number: str = ""
    os_version: str = ""
    uptime_cs: Optional[int] = None
    last_poll_at: Optional[datetime] = None
    failed_since: Optional[datetime] = None
    last_status: str = ""               # "", "OK", "FAILED", "UNCONFIGURED"
    last_error: str = ""
    port_count: int = 0
    ports_up: int = 0
    ports_other: int = 0
    psu_total: int = 0
    psu_on: int = 0
    psu_detail: str = ""
    slot_total: int = 0
    slot_on: int = 0
    slot_detail: str = ""
    stack_inventory: dict = field(default_factory=dict)  # learned member IDs and last reliable states
    cpu_percent: Optional[int] = None
    temperature_c: Optional[int] = None
    temperature_detail: str = ""
    psu_alert_open: bool = False
    slot_alert_open: bool = False
    cpu_alert_open: bool = False
    temp_alert_open: bool = False
    reboot_detected_at: Optional[datetime] = None
    reboot_prev_uptime_cs: Optional[int] = None
    reboot_ack_at: Optional[datetime] = None
    profile_version: str = ""
    version_override: str = ""          # "" (inherit), "v2c", "v3"
    sec_level_override: str = ""
    username_override: str = ""
    auth_protocol_override: str = ""
    auth_password_override: str = ""    # encrypted (SecretBox)
    priv_protocol_override: str = ""
    priv_password_override: str = ""    # encrypted (SecretBox)
    context_override: str = ""

    @property
    def effective_override_version(self) -> str:
        if self.version_override in ("v2c", "v3"):
            return self.version_override
        if self.username_override:
            return "v3"
        if self.community_override:
            return "v2c"
        return ""

    @property
    def has_credential_override(self) -> bool:
        return bool(self.effective_override_version)

    @property
    def has_override(self):
        return self.has_credential_override or self.port_override is not None

    @property
    def stack_status(self):
        return self.stack_inventory.get("status", "")

    @property
    def stack_source(self):
        return self.stack_inventory.get("table", "") if self.stack_inventory.get("members") else ""

    @property
    def stack_rows(self):
        members = self.stack_inventory.get("members", {})
        return [{"id": int(key), "role": row["role"], "missing": row["missing"]}
                for key, row in sorted(members.items(), key=lambda pair: int(pair[0]))]

    @property
    def psu_down(self):
        return max(0, self.psu_total - self.psu_on)

    @property
    def slot_down(self):
        return max(0, self.slot_total - self.slot_on)

    @property
    def ports_down(self):
        return max(0, self.port_count - self.ports_up - self.ports_other)

    @property
    def has_health_alert(self):
        return self.psu_alert_open or self.slot_alert_open or self.cpu_alert_open or self.temp_alert_open

    @property
    def reboot_open(self):
        return self.reboot_detected_at is not None and (
            self.reboot_ack_at is None or self.reboot_ack_at < self.reboot_detected_at
        )


@dataclass(frozen=True)
class SnmpTarget:
    """Resolved target handed to the UDP SNMPv2c/v3 client (never logged or returned to browsers)."""
    ip: str
    port: int
    community: str = field(default="", repr=False)      # plaintext community for v2c wire packet
    timeout_s: int = 3
    retries: int = 1
    version: str = "v2c"                                # "v2c" | "v3"
    sec_level: str = "noAuthNoPriv"                     # "noAuthNoPriv" | "authNoPriv" | "authPriv"
    username: str = ""
    auth_protocol: str = "SHA-256"
    auth_password: str = field(default="", repr=False)  # plaintext USM auth passphrase
    priv_protocol: str = "AES"
    priv_password: str = field(default="", repr=False)  # plaintext USM privacy passphrase
    context_name: str = ""
    stack_hint: bool = False             # cached S5735 identity; only honored for Huawei
    stack_table: str = ""               # previously working, documented role table


@dataclass(frozen=True)
class SnmpSnapshot:
    """Inventory facts extracted from SNMPv2-MIB, ENTITY-MIB and IF-MIB."""
    sys_name: str = ""
    sys_descr: str = ""
    sys_object_id: str = ""
    sys_location: str = ""
    sys_contact: str = ""
    model_name: str = ""
    serial_number: str = ""
    os_version: str = ""
    uptime_cs: Optional[int] = None
    port_count: int = 0
    ports_up: int = 0
    ports_other: int = 0
    psu_total: int = 0
    psu_on: int = 0
    psu_detail: str = ""
    slot_total: int = 0
    slot_on: int = 0
    slot_detail: str = ""
    cpu_percent: Optional[int] = None
    temperature_c: Optional[int] = None
    temperature_detail: str = ""
    temp_alert: Optional[bool] = None
    interfaces: tuple = ()
    fru_inventory_read: bool = False  # Cisco FRU rows were checked even if none identified a supply
    stack_checked: bool = False
    stack_members: Optional[dict] = None  # None = unavailable/incomplete; map = complete member table
    stack_table: str = ""
    ip_inventory: Optional["AddressInventory"] = None
    ip_coverage: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class InterfaceRow:
    """One network interface from IF-MIB (ifTable + ifXTable)."""
    index: int
    name: str
    descr: str
    alias: str
    if_type: int
    admin_status: str
    oper_status: str
    speed_mbps: int
    mtu: int
    mac: str
    in_errors: Optional[int]
    out_errors: Optional[int]
    in_discards: Optional[int]
    out_discards: Optional[int]
    is_physical: bool
    tx_power_dbm: Optional[float] = None
    rx_power_dbm: Optional[float] = None
    parent_index: Optional[int] = None
    parent_relation: str = ""  # member or subinterface; absent is unverified
    parent_source: str = ""
    link_status: Optional[str] = None  # independent vendor-reported link/PHY state, not ifAdminStatus
    link_status_source: str = ""
    protocol_status: Optional[str] = None  # independent vendor-reported line protocol
    protocol_status_source: str = ""
    pvid: Optional[int] = None
    tagged_vlans: Optional[tuple] = None
    untagged_vlans: Optional[tuple] = None
    name_source: str = ""  # actual IF-MIB name/description, or explicit ifIndex-only label



@dataclass(frozen=True)
class NeighborRow:
    """One discovered LLDP or CDP neighbor."""
    protocol: str
    local_port: str
    remote_device: str
    remote_port: str
    remote_ip: str
    remote_descr: str
