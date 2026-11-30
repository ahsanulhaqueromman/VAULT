"""RADIUS - entities: a NAS client (a router or switch FreeRADIUS accepts requests from)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class NasClient:
    """One row of FreeRADIUS's nas table. `secret` is the shared secret in plain text (FreeRADIUS needs it so):
    send it to the browser only when an administrator asks for it."""
    id: int
    nasname: str                 # address or network
    shortname: str = ""
    type: str = "other"          # vendor; the FreeRADIUS policies read it on every login
    secret: str = ""
    description: str = ""
