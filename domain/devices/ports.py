"""Devices - ports: what the use cases need from the outside world. Infrastructure implements them."""
from typing import Iterable, Optional, Protocol

from domain.devices.entities import Device, SavedLogin


class DeviceRepository(Protocol):
    def get(self, device_id: int) -> Optional[Device]: ...

    def list_all(self) -> list: ...                               # [Device], in the order they were added

    def ip_in_use(self, ip: str, exclude_id: Optional[int] = None) -> bool: ...

    def existing_ips(self) -> set: ...

    def save(self, device: Device) -> Device: ...                 # insert (id None) or update; returns with id

    def delete(self, device_id: int) -> None: ...

    def delete_many(self, ids: Optional[Iterable[int]]) -> int: ...    # None = every device

    def saved_login(self, credential_id) -> Optional[SavedLogin]: ...

    def with_login(self) -> list: ...                             # [Device] with username + password, newest first

    def set_login(self, ids: Iterable[int], username: str, password: str) -> int: ...   # password encrypted

    def record_backup_status(self, device_id: int, status: str, name: str = "") -> None: ...


class InitialBackup(Protocol):
    """Back up newly added devices at once (or queue them behind a running job)."""

    def start(self, device_ids: list, started_by: str): ...      # -> job id, "queued" or None
