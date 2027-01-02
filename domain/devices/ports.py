"""Devices - ports: what the use cases need from the outside world. Infrastructure implements them."""
from typing import ContextManager, Iterable, Optional, Protocol

from domain.devices.entities import Device, SavedLogin


class DeviceRepository(Protocol):
    def get(self, device_id: int) -> Optional[Device]: ...

    def list_all(self, ids: Optional[Iterable[int]] = None) -> list: ...  # [Device], in insertion order

    def inventory_index(self, *, search: bool, sort: str) -> list: ...  # fields used to select a page

    def search_directory(self) -> list: ...

    def device_count(self) -> int: ...

    def ip_in_use(self, ip: str, exclude_id: Optional[int] = None) -> bool: ...

    def existing_ips(self) -> set: ...

    def atomic(self) -> ContextManager: ...

    def edit(self, device_id: int) -> ContextManager[Device]: ...  # locked device, atomic inventory + SNMP changes

    def save(self, device: Device, *, reset_backup: bool = False) -> Device: ...

    def delete(self, device_id: int) -> None: ...

    def delete_many(self, ids: Optional[Iterable[int]]) -> int: ...    # None = every device

    def saved_login(self, credential_id) -> Optional[SavedLogin]: ...

    def with_login(self) -> list: ...                             # [Device] with username + password, newest first

    def set_login(self, ids: Iterable[int], username: str, password: str) -> int: ...   # password encrypted

    def record_backup_status(self, device_id: int, status: str, name: str = "", *, expected_ip=None) -> int: ...


class InitialBackup(Protocol):
    """Back up saved devices at once or queue them behind a running job."""

    def start(self, device_ids: list, started_by: str, *, edited: bool = False): ...


class DeviceDirectory(Protocol):
    """Read-only view of the inventory for the other features (backups, scheduling, monitoring, reports).
    It hands out Device entities and plain values, never storage rows. infrastructure/devices/queries.py."""

    def devices_by_id(self) -> list: ...                          # [Device], in the order they were added

    def mount_page(self, paging, term, pinned=None) -> tuple: ...

    def unracked_page(self, paging, query) -> tuple: ...

    def backup_inventory(self) -> list: ...                       # id, name, IP, type and backup flag

    def devices_with_ids(self, ids: Iterable[int]) -> list: ...   # [Device]; empty ids = every device

    def devices_with_pks(self, ids: Iterable[int]) -> list: ...   # [Device]; empty ids = []

    def devices_with_ips(self, ips: Iterable[str]) -> list: ...   # [Device]

    def get_device(self, pk: int) -> Device: ...                  # NotFound when missing

    def device_names(self, ids: Iterable[int]) -> list: ...       # [{id, name, ip, last_status, last_run}]

    def maintenance_ids(self) -> set: ...

    def failing_devices(self) -> list: ...                        # same shape, last backup FAILED

    def find_by_name_or_ip(self, value: str) -> bool: ...

    def id_ip_pairs(self, ids: Optional[Iterable[int]] = None) -> list: ...    # [(id, ip)]

    def device_count(self) -> int: ...

    def type_and_status(self) -> list: ...                        # [(device_type, last_status)]

    def names_by_ip(self) -> dict: ...                            # {ip: name}
