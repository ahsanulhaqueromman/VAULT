"""Accounts - ports. Infrastructure implements them with Django auth, sessions and PostgreSQL."""
from typing import Optional, Protocol

from domain.accounts.entities import UserAccount


class UserRepository(Protocol):
    def get(self, user_id: int) -> Optional[UserAccount]: ...

    def find(self, username: str) -> Optional[UserAccount]: ...      # ignoring upper / lower case

    def any_exists(self) -> bool: ...

    def first_user_id(self) -> Optional[int]: ...                    # the install account (lowest id)

    def create(self, username: str, password: str, role: str, is_active: bool = True) -> UserAccount: ...   # Conflict when taken

    def lock(self, user_id: int) -> UserAccount: ...                 # row lock inside UnitOfWork.atomic()

    def save(self, user: UserAccount, password: Optional[str] = None) -> None: ...

    def delete(self, user_id: int) -> None: ...

    def other_active_admins(self, user_id: int) -> int: ...


class PasswordChecker(Protocol):
    def verify(self, user_id: Optional[int], password: str) -> bool: ...   # same time for unknown users

    def strength_problem(self, password: str, username: str) -> str: ...  # '' when strong enough


class LoginThrottle(Protocol):
    def attempt(self, ip: str, username: str): ...                   # context manager: one check at a time

    def is_locked(self, ip: str, username: str, known_browser: bool = False) -> bool: ...

    def register_failure(self, ip: str, username: str, known_browser: bool = False) -> None: ...

    def clear(self, ip: str, username: str) -> None: ...

    def password_change_locked(self, user_id: int) -> bool: ...

    def register_password_change_failure(self, user_id: int) -> None: ...

    def clear_password_change(self, user_id: int) -> None: ...


class SessionRevoker(Protocol):
    def revoke(self, user_id: int) -> None: ...                      # sign the user out everywhere


class UnitOfWork(Protocol):
    def atomic(self): ...                                            # context manager: all or nothing


class AccountQueries(Protocol):
    """Read models for the Users page (online state, last sign-in address, history)."""

    def user_rows(self) -> list: ...

    def signin_history(self, account: str, result: str, q: str, limit: int, *, paging=None) -> list | tuple: ...

    def signin_summary(self) -> dict: ...
