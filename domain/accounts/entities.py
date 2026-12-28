"""Accounts - entities and roles of the web users (not RADIUS users)."""
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

VIEWER, OPERATOR, ADMIN = "viewer", "operator", "admin"
ROLE_LABELS = {VIEWER: "Viewer", OPERATOR: "Operator", ADMIN: "Administrator"}
ROLE_LEVEL = {VIEWER: 1, OPERATOR: 2, ADMIN: 3}   # viewer reads; operator adds devices + runs backups; admin all


def role_allows(role, is_active, minimum):
    """True when an active account with `role` has at least the `minimum` role."""
    required = ROLE_LEVEL.get(minimum)
    return bool(is_active) and required is not None and ROLE_LEVEL.get(role, 0) >= required


@dataclass
class UserAccount:
    id: Optional[int]
    username: str
    role: str = VIEWER
    is_active: bool = True
    is_superuser: bool = False
    date_joined: Optional[datetime] = None
    last_login: Optional[datetime] = None

    @property
    def is_active_admin(self):
        return self.role == ADMIN and self.is_active

    def has_role(self, minimum):
        return role_allows(self.role, self.is_active, minimum)
