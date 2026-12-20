"""Racks domain rules: hardware categories, U-slot bounds/overlap checks, capacity and power math. Pure Python."""
import re

from domain.shared.errors import ValidationError

_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

GROUPS = ("network", "security", "compute", "passive", "power")
GROUP_LABELS = {
    "network": "Switches, Routers & OLTs",
    "security": "Security & Firewalls",
    "compute": "Servers & Storage",
    "passive": "ODF, Patch & Cable Mgr",
    "power": "PDU & UPS Power",
}

CATEGORIES = {
    "switch": {"label": "Switch", "group": "network", "default_u": 1, "default_ports": 24},
    "router": {"label": "Router", "group": "network", "default_u": 2, "default_ports": 8},
    "firewall": {"label": "Firewall", "group": "security", "default_u": 1, "default_ports": 16},
    "olt": {"label": "OLT", "group": "network", "default_u": 2, "default_ports": 16},
    "server": {"label": "Server", "group": "compute", "default_u": 2, "default_ports": 0},
    "odf": {"label": "Fiber ODF", "group": "passive", "default_u": 1, "default_ports": 24},
    "patch": {"label": "Patch Panel", "group": "passive", "default_u": 1, "default_ports": 24},
    "cable": {"label": "Cable Manager", "group": "passive", "default_u": 1, "default_ports": 0},
    "pdu": {"label": "PDU", "group": "power", "default_u": 1, "default_ports": 0},
    "ups": {"label": "UPS", "group": "power", "default_u": 4, "default_ports": 0},
    "other": {"label": "Other", "group": "passive", "default_u": 1, "default_ports": 0},
}

FACES = ("front", "rear", "both")
FACE_LABELS = {"front": "Front", "rear": "Rear", "both": "Full depth (Front + Rear)"}

MIN_RACK_U, MAX_RACK_U = 4, 60
MIN_DEPTH_MM, MAX_DEPTH_MM = 400, 1500
MAX_POWER_BUDGET_W = 100000
MAX_ITEM_U = 16
MAX_ITEM_POWER_W = 50000
MAX_ITEM_PORTS = 128


def _int(value, default, minimum, maximum, field, label):
    if value is None or value == "":
        return default
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise ValidationError(f"{label} must be a whole number", field=field)
    try:
        num = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ValidationError(f"{label} must be a whole number", field=field)
    if num < minimum or num > maximum:
        raise ValidationError(f"{label} must be between {minimum} and {maximum}", field=field)
    return num


def _text(value, max_len, field, label, required=False, default=""):
    raw = _CTRL_CHARS.sub("", str(default if value is None else value)).strip()
    if not raw:
        if required:
            raise ValidationError(f"{label} is required", field=field)
        return default
    if len(raw) > max_len:
        raise ValidationError(f"{label} must be {max_len} characters or fewer", field=field)
    return raw


def faces_conflict(a, b):
    """True when two mounted units share front, rear, or full-depth space."""
    return a == "both" or b == "both" or a == b


def u_range(start_u, u_size):
    return start_u, start_u + u_size - 1


def validate_rack(data):
    """Validate rack creation/update fields -> normalized dict."""
    name = _text(data.get("name"), 80, "name", "Rack name", required=True)
    site = _text(data.get("site"), 80, "site", "Site / Data Center", required=False, default="Main Data Center") or "Main Data Center"
    room = _text(data.get("room"), 80, "room", "Room / Row", required=False, default="")
    u_height = _int(data.get("u_height"), 42, MIN_RACK_U, MAX_RACK_U, "u_height", "Rack height (U)")
    depth_mm = _int(data.get("depth_mm"), 1000, MIN_DEPTH_MM, MAX_DEPTH_MM, "depth_mm", "Rack depth (mm)")
    power_budget_w = _int(data.get("power_budget_w"), 0, 0, MAX_POWER_BUDGET_W, "power_budget_w", "Power budget (W)")
    notes = _text(data.get("notes"), 500, "notes", "Notes", required=False, default="")
    return {
        "name": name,
        "site": site,
        "room": room,
        "u_height": u_height,
        "depth_mm": depth_mm,
        "power_budget_w": power_budget_w,
        "notes": notes,
    }


def validate_rack_shrink(new_u_height, items):
    """Refuse shrinking rack height below an already mounted unit."""
    for item in items:
        _, end_u = u_range(item.start_u, item.u_size)
        if end_u > new_u_height:
            raise ValidationError(
                f"Cannot shrink rack to {new_u_height}U: {item.label} occupies U{item.start_u}–U{end_u}",
                field="u_height",
            )


def validate_item(data, rack_u_height, existing_items, exclude_id=None, default_label=""):
    """Validate mounted hardware bounds, face, specs, and U-slot overlaps -> normalized dict."""
    category = str(data.get("category") or "switch").strip().lower()
    if category not in CATEGORIES:
        raise ValidationError("Choose a valid hardware type", field="category")
    meta = CATEGORIES[category]
    face = str(data.get("face") or "front").strip().lower()
    if face not in FACES:
        raise ValidationError("Side must be front, rear, or both", field="face")
    u_size = _int(data.get("u_size"), meta["default_u"], 1, MAX_ITEM_U, "u_size", "Height (U)")
    start_u = _int(data.get("start_u"), 1, 1, rack_u_height, "start_u", "Bottom U slot")
    end_u = start_u + u_size - 1
    if end_u > rack_u_height:
        raise ValidationError(
            f"A {u_size}U unit starting at U{start_u} reaches U{end_u}, above this {rack_u_height}U rack",
            field="start_u",
        )
    power_w = _int(data.get("power_w"), 0, 0, MAX_ITEM_POWER_W, "power_w", "Power draw (W)")
    port_count = _int(data.get("port_count"), meta["default_ports"], 0, MAX_ITEM_PORTS, "port_count", "Port count")
    label = _text(data.get("label") if data.get("label") else default_label, 120, "label", "Label", required=True)
    vendor = _text(data.get("vendor"), 60, "vendor", "Vendor / Brand", required=False, default="")
    model_name = _text(data.get("model_name"), 120, "model_name", "Model", required=False, default="")
    mgmt_ip = _text(data.get("mgmt_ip"), 64, "mgmt_ip", "Management IP", required=False, default="")
    if mgmt_ip and any(ch.isspace() for ch in mgmt_ip):
        raise ValidationError("Management IP cannot contain spaces", field="mgmt_ip")
    serial_number = _text(data.get("serial_number"), 80, "serial_number", "Serial number", required=False, default="")
    notes = _text(data.get("notes"), 500, "notes", "Notes", required=False, default="")

    for other in existing_items:
        if exclude_id is not None and other.id == exclude_id:
            continue
        o_start, o_end = u_range(other.start_u, other.u_size)
        if not (end_u < o_start or start_u > o_end) and faces_conflict(face, other.face):
            u_span = f"U{start_u}" if u_size == 1 else f"U{start_u}–U{end_u}"
            o_span = f"U{o_start}" if other.u_size == 1 else f"U{o_start}–U{o_end}"
            raise ValidationError(
                f"{u_span} overlaps with {other.label} ({o_span}, {other.face})",
                field="start_u",
            )

    return {
        "label": label,
        "category": category,
        "vendor": vendor,
        "model_name": model_name,
        "mgmt_ip": mgmt_ip,
        "serial_number": serial_number,
        "start_u": start_u,
        "u_size": u_size,
        "face": face,
        "power_w": power_w,
        "port_count": port_count,
        "notes": notes,
    }


def free_slot(rack_u_height, existing_items, u_size=1, face="front", exclude_id=None, prefer_top=True):
    """Find the best available start_u for a unit of height `u_size` on `face`, or None if full."""
    if u_size < 1 or u_size > rack_u_height:
        return None
    blocked = set()
    for item in existing_items:
        if exclude_id is not None and item.id == exclude_id:
            continue
        if faces_conflict(face, item.face):
            for u in range(item.start_u, min(rack_u_height, item.start_u + item.u_size - 1) + 1):
                blocked.add(u)
    candidates = range(rack_u_height - u_size + 1, 0, -1) if prefer_top else range(1, rack_u_height - u_size + 2)
    for start_u in candidates:
        if all((u not in blocked) for u in range(start_u, start_u + u_size)):
            return start_u
    return None


def rack_stats(rack, items):
    """Compute U capacity, category breakdown, power utilization, and linked device count."""
    u_group = {}
    power_w = 0
    linked_ids = set()
    front_items = sorted(items, key=lambda x: (x.face == "rear", x.start_u))
    for item in front_items:
        power_w += item.power_w
        if item.device_id is not None:
            linked_ids.add(item.device_id)
        grp = CATEGORIES.get(item.category, CATEGORIES["other"])["group"]
        for u in range(item.start_u, min(rack.u_height, item.start_u + item.u_size - 1) + 1):
            u_group.setdefault(u, grp)

    occupied_u = len(u_group)
    free_u = max(0, rack.u_height - occupied_u)
    utilization_pct = round(occupied_u / rack.u_height * 100) if rack.u_height else 0
    groups_u = {g: 0 for g in GROUPS}
    for grp in u_group.values():
        groups_u[grp] = groups_u.get(grp, 0) + 1

    budget = rack.power_budget_w or 0
    power_pct = min(999, round(power_w / budget * 100)) if budget > 0 else None
    return {
        "occupied_u": occupied_u,
        "free_u": free_u,
        "utilization_pct": utilization_pct,
        "groups_u": groups_u,
        "item_count": len(items),
        "power_w": power_w,
        "power_pct": power_pct,
        "linked_devices": len(linked_ids),
    }


def site_summaries(racks_payload):
    """Aggregate per-site rack counts, U capacity, hardware count, and power budget alphabetically."""
    by_site = {}
    for rack in racks_payload:
        site = rack["site"]
        entry = by_site.setdefault(
            site,
            {
                "site": site,
                "racks": 0,
                "total_u": 0,
                "occupied_u": 0,
                "items": 0,
                "power_w": 0,
                "power_budget_w": 0,
                "linked_ids": set(),
            },
        )
        entry["racks"] += 1
        entry["total_u"] += rack["u_height"]
        entry["occupied_u"] += rack["stats"]["occupied_u"]
        entry["items"] += rack["stats"]["item_count"]
        entry["power_w"] += rack["stats"]["power_w"]
        entry["power_budget_w"] += rack["power_budget_w"]
        for item in rack["items"]:
            dev = item.get("device")
            if dev:
                entry["linked_ids"].add(dev["id"])

    out = []
    for site in sorted(by_site.keys(), key=str.lower):
        e = by_site[site]
        total_u = e["total_u"]
        occupied_u = e["occupied_u"]
        budget = e["power_budget_w"]
        power_pct = min(999, round(e["power_w"] / budget * 100)) if budget > 0 else None
        out.append(
            {
                "site": site,
                "racks": e["racks"],
                "total_u": total_u,
                "occupied_u": occupied_u,
                "free_u": max(0, total_u - occupied_u),
                "utilization_pct": round(occupied_u / total_u * 100) if total_u else 0,
                "items": e["items"],
                "power_w": e["power_w"],
                "power_budget_w": budget,
                "power_pct": power_pct,
                "linked_devices": len(e["linked_ids"]),
            }
        )
    return out


def overview_summary(racks_payload):
    """Aggregate KPI totals across all racks and sites (total U, utilization %, mounted hardware, power)."""
    total_racks = len(racks_payload)
    sites = sorted({r["site"] for r in racks_payload}, key=str.lower)
    total_u = sum(r["u_height"] for r in racks_payload)
    occupied_u = sum(r["stats"]["occupied_u"] for r in racks_payload)
    total_items = sum(r["stats"]["item_count"] for r in racks_payload)
    total_power_w = sum(r["stats"]["power_w"] for r in racks_payload)
    total_budget_w = sum(r["power_budget_w"] for r in racks_payload)
    utilization_pct = round(occupied_u / total_u * 100) if total_u else 0
    power_pct = min(999, round(total_power_w / total_budget_w * 100)) if total_budget_w > 0 else None

    seen_devs = set()
    for rack in racks_payload:
        for item in rack["items"]:
            dev = item.get("device")
            if dev:
                seen_devs.add(dev["id"])

    return {
        "racks": total_racks,
        "sites": len(sites),
        "site_names": sites,
        "total_u": total_u,
        "occupied_u": occupied_u,
        "free_u": max(0, total_u - occupied_u),
        "utilization_pct": utilization_pct,
        "items": total_items,
        "linked_devices": len(seen_devs),
        "power_w": total_power_w,
        "power_budget_w": total_budget_w,
        "power_pct": power_pct,
    }
