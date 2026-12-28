"""Scheduling - ports: what the scheduling use cases need from the outside. Infrastructure implements them."""
from typing import Iterable, Protocol


class SettingsStore(Protocol):
    """Key -> text settings (the AppSetting table)."""

    def get(self, key: str) -> str: ...                          # stored value or its default

    def many(self, keys: Iterable[str]) -> dict: ...             # {key: stored value} of the keys that are stored

    def put(self, values: dict) -> None: ...                     # all in one transaction


class JobMonitor(Protocol):
    def job_running(self) -> bool: ...                           # a backup job is running right now
