"""Audit trail - entities: one recorded action."""
from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass(frozen=True)
class AuditEntry:
    """Who did what to which thing, when and from where. `detail` never holds a password or a configuration."""
    username: str
    action: str                     # "device.add", "backup.download", "login.failed" ...
    target: str = ""
    detail: str = ""
    remote_addr: Optional[str] = None
    ts: Optional[datetime] = None   # set by the store when the entry is written
    id: Optional[int] = None
    occurrences: int = 1
