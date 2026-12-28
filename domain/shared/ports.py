"""Interfaces (ports) several features share. Infrastructure implements them; use cases only see these."""
from typing import Protocol


class SecretBox(Protocol):
    """Encrypts secrets at rest (device passwords). Implemented with Fernet in infrastructure."""

    def encrypt(self, plain: str) -> str: ...

    def decrypt(self, token: str) -> str: ...


class Clock(Protocol):
    def __call__(self): ...

    def now(self): ...
