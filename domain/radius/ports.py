"""RADIUS - ports: the FreeRADIUS database as the use cases see it. Infrastructure implements them
(infrastructure/radius/selectors.py and services.py, wrapped so a database that is down raises Unavailable)."""
from typing import Optional, Protocol

from domain.radius.entities import NasClient


class RadiusDirectory(Protocol):
    def paged_users(self, query, level, paging) -> tuple: ...

    def nas_exists(self, nasname: str) -> bool: ...

    def paged_nas(self, query, paging) -> tuple: ...

    def list_users(self, query: str = "") -> list: ...           # [{username, level, devices, types, ...}]

    def user_exists(self, username: str) -> bool: ...

    def canonical_username(self, username: str) -> Optional[str]: ...

    def access_of(self, username: str) -> dict: ...

    def selectable_devices(self) -> list: ...                    # [{name, ip, single, role}]

    def distinct_roles(self) -> list: ...                        # device-group suggestions

    def limit_diagnostic(self, hours: int = 24) -> tuple[str, list]: ...     # accepted logins outside a user's devices

    def deactivation_diagnostic(self, hours: int = 24) -> tuple[str, list]: ...  # deactivated users FreeRADIUS still accepted

    def nas_rows(self) -> list: ...                              # NAS Clients without their secrets

    def get_nas(self, pk: int) -> NasClient: ...                 # NotFound when missing

    # (logins newest first as dicts with authdate, whether the devices log the NAS address)
    def recent_logins(self, q: str = "", limit: int = 20000, since=None, until=None, result: str = "") -> tuple: ...

    def paged_logins(self, q: str = "", since=None, until=None, result: str = "",
                     page: int = 1, size: int = 10, anchor=None) -> tuple: ...

    def login_summary(self, hours: int = 24, since=None, until=None) -> dict: ...


class RadiusAdmin(Protocol):
    def create_user(self, username: str, password: str, level: str, devices=(), types=(), *, allow_all=False) -> None: ...

    # None = leave as it is
    def update_user(self, username: str, level: Optional[str] = None, password: Optional[str] = None,
                    devices=None, types=None, *, allow_all=False) -> None: ...

    def set_user_active(self, username: str, active: bool) -> None: ...   # False = FreeRADIUS refuses every login

    def delete_user(self, username: str) -> None: ...

    def add_nas_devices(self, addresses_text: str, names_text: str, vendor: str, secret: str = "",
                        description: str = "", role: str = "") -> dict: ...    # {added, skipped, secret, ...}

    def update_nas_type(self, device: NasClient, vendor: str) -> None: ...

    def update_nas_role(self, device: NasClient, role: str) -> str: ...        # the group as stored

    def delete_nas(self, device: NasClient) -> bool: ...                       # True when FreeRADIUS restarted

    def reload_permission_ok(self) -> bool: ...                                # VAULT may restart FreeRADIUS

    def audit(self, actor: str, action: str, target: str = "", detail: str = "", ip=None) -> None: ...
