"""Who is asking: the part of the signed-in person the rules need (no Django user object)."""
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Actor:
    id: Optional[int]
    username: str
    is_admin: bool = False
    is_superuser: bool = False

    @classmethod
    def system(cls, name="system"):
        """Work started by the server itself (scheduler, management command)."""
        return cls(id=None, username=name, is_admin=True, is_superuser=False)
