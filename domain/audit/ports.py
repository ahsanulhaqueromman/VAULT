"""Audit trail - ports: the store the use cases write to and read from. Infrastructure implements it."""
from typing import Iterable, Optional, Protocol

from domain.audit.entities import AuditEntry


class AuditStore(Protocol):
    def add(self, entry: AuditEntry) -> None: ...

    def add_many(self, entries: Iterable[AuditEntry]) -> None: ...  # atomic append-only batch

    def recent_window(self, exclude_actions, window): ...

    def recent(self, limit: int, exclude_actions: Iterable[str]) -> list: ...      # [AuditEntry], newest first

    def last_of(self, username: str, action: str) -> Optional[AuditEntry]: ...

    def last_by_username(self, usernames: Iterable[str], action: str) -> dict[str, AuditEntry]: ...

    # entries of these actions, newest first; account = target (exact, any case), q = part of target,
    # address or detail
    def find(self, actions: Iterable[str], account: str, q: str, limit: int, *, paging=None) -> list | tuple: ...

    # {action: number of recorded occurrences since `hours` ago} and how many different targets had `distinct_action`
    def counts_since(self, hours: int, actions: Iterable[str], distinct_action: str) -> tuple: ...
