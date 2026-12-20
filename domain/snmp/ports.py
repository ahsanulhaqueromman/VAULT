"""SNMPv2c ports: repository, UDP client and rack hardware sync interfaces."""
from typing import Iterable, Optional, Protocol

from domain.snmp.entities import DeviceSnmp, SnmpProfile, SnmpSnapshot, SnmpTarget


class SnmpRepository(Protocol):
    def list_profiles(self) -> list: ...                              # [SnmpProfile]

    def get_profile(self, profile_id: int) -> Optional[SnmpProfile]: ...

    def get_default_profile(self) -> Optional[SnmpProfile]: ...

    def profile_name_in_use(self, name: str, exclude_id: Optional[int] = None) -> bool: ...

    def save_profile(self, profile: SnmpProfile) -> SnmpProfile: ...

    def delete_profile(self, profile_id: int) -> None: ...

    def get_device_snmp(self, device_id: int) -> Optional[DeviceSnmp]: ...

    def list_device_snmp(self, device_ids: Optional[Iterable[int]] = None) -> dict: ...   # {device_id: DeviceSnmp}

    def save_device_snmp(self, cfg: DeviceSnmp, *, expected_ip: Optional[str] = None) -> DeviceSnmp: ...

    def list_open_reboots(self, limit: Optional[int] = 10) -> tuple: ...        # None returns all

    def list_open_health_alerts(self, limit: Optional[int] = 10) -> tuple: ...

    def fleet_summary(self, limit: int = 5) -> dict: ...

    def acknowledge_reboot(self, device_id: int, ack_at) -> bool: ...

    def acknowledge_all_reboots(self, ack_at) -> int: ...


class SnmpClient(Protocol):
    def poll_inventory(self, target: SnmpTarget) -> SnmpSnapshot: ...

    def poll_live(self, target: SnmpTarget) -> tuple: ...             # (list[InterfaceRow], list[NeighborRow])


class RackSyncPort(Protocol):
    def sync_device_hardware(self, device_id: int, model_name: str, serial_number: str, port_count: int) -> int: ...
