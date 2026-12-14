"""Racks domain entities: physical cabinet and mounted unit records."""
from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class Rack:
    """One physical server/network cabinet in a Data Center or PoP."""
    id: Optional[int]
    name: str
    site: str = "Main Data Center"
    room: str = ""
    u_height: int = 42
    depth_mm: int = 1000
    power_budget_w: int = 0
    notes: str = ""
    created_at: Optional[datetime] = None


@dataclass
class RackItem:
    """One piece of hardware (or passive panel/power unit) mounted inside a rack."""
    id: Optional[int]
    rack_id: int
    device_id: Optional[int]
    label: str
    category: str = "switch"
    vendor: str = ""
    model_name: str = ""
    mgmt_ip: str = ""
    serial_number: str = ""
    start_u: int = 1
    u_size: int = 1
    face: str = "front"
    power_w: int = 0
    port_count: int = 24
    notes: str = ""
