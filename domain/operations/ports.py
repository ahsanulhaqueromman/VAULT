"""What the operations use cases (show-command runner, device health) need from outside."""
from typing import Optional, Protocol


class Inventory(Protocol):
    def devices(self, ids=None) -> list: ...            # [(id, name, ip, device_type)]; None = every device


class Shell(Protocol):
    def run(self, device_id, commands) -> list: ...     # [(command, output or None, error)]; raises OperationFailed


class JobStore(Protocol):
    def create(self, kind, started_by, commands, device_ids) -> str: ...
    def add_result(self, job_id, result) -> None: ...   # result: dict (one device)
    def finish(self, job_id) -> None: ...
    def get(self, job_id) -> Optional[dict]: ...
    def recent(self, limit) -> list: ...


class HealthStore(Protocol):
    def save(self, reading) -> None: ...                 # HealthReading; replaces the device's previous one
    def all(self) -> list: ...
