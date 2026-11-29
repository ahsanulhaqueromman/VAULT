"""Audit trail - ports: the store the use cases write to and read from. Infrastructure implements it."""
from typing import Iterable, Optional, Protocol

from domain.audit.entities import AuditEntry


class AuditStore(Protocol):
    def add(self, entry: AuditEntry) -> None: ...

    def recent(self, limit: int, exclude_actions: Iterable[str]) -> list: ...      # [AuditEntry], newest first

    def last_of(self, username: str, action: str) -> Optional[AuditEntry]: ...

    # entries of these actions, newest first; account = target (exact, any case), q = part of target,
    # address or detail
    def find(self, actions: Iterable[str], account: str, q: str, limit: int) -> list: ...

    # {action: number of entries since `hours` ago} and how many different targets had `distinct_action`
    def counts_since(self, hours: int, actions: Iterable[str], distinct_action: str) -> tuple: ...
