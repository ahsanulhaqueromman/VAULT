"""Devices - business rules: validation and who may do what. Pure functions, no I/O, no Django."""
import ipaddress
import re

from domain.shared.addresses import is_single_ip
from domain.devices.command_policy import command_problem
from domain.devices.entities import DeviceInput
from domain.devices.vendors import ALIASES, HOSTRX, VENDORS
from domain.shared.errors import PermissionDenied, ValidationError

IPLIKE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
NAME_MAX, COMMAND_MAX, USERNAME_MAX = 100, 500, 150
_THIS_NET = ipaddress.ip_network("0.0.0.0/8")

SAVED_LOGIN_ADMIN_ONLY = "Only an administrator can use a saved login. Type the username and password instead."
NEW_ADDRESS_NEEDS_PASSWORD = ("To change the address or SSH port, type the device's password again{secret} "
                              "(or ask an administrator). The saved one is only sent to the address it was saved for.")


def is_valid_host(value):
    """True for a valid IPv4/IPv6 literal or DNS hostname."""
    return bool(value) and (is_single_ip(value) or bool(HOSTRX.match(value)))


def is_special_use(value):
    """True for literal loopback, link-local, multicast, unspecified or reserved IP addresses."""
    try:
        a = ipaddress.ip_address(value)
    except ValueError:
        return False          # a hostname: checked at connect time by core.netguard
    return (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved
            or (a.version == 4 and a in _THIS_NET))


def _text(data, key):
    value = data.get(key)
    return value.strip() if isinstance(value, str) else ""


def validate(data):
    """A device payload from the browser -> DeviceInput, or ValidationError. Empty password / secret = keep."""
    data = data or {}
    ip, command = _text(data, "ip"), _text(data, "command")
    name, username = _text(data, "name"), _text(data, "username")
    device_type = _text(data, "device_type")
    if ip and not is_valid_host(ip):
        raise ValidationError("IP address or hostname is not valid", field="ip")
    if ip and is_special_use(ip):
        raise ValidationError("This is a loopback or special-use address and cannot be backed up", field="ip")
    if command and (problem := command_problem(command)):
        raise ValidationError(f"Custom command {problem}", field="command")
    device_type = ALIASES.get(device_type, device_type)
    if device_type and device_type not in VENDORS:
        raise ValidationError("Unknown device type", field="device_type")
    if device_type == "other" and not command:
        raise ValidationError("Custom command is required for the Other device type", field="command")
    if len(name) > NAME_MAX:
        raise ValidationError(f"Name can be at most {NAME_MAX} characters", field="name")
    if len(command) > COMMAND_MAX:
        raise ValidationError(f"Custom command can be at most {COMMAND_MAX} characters", field="command")
    if len(username) > USERNAME_MAX:
        raise ValidationError(f"Username can be at most {USERNAME_MAX} characters", field="username")
    raw_port = data.get("port")
    if isinstance(raw_port, bool):
        raise ValidationError("SSH port must be a number", field="port")
    try:
        port = 22 if raw_port in (None, "") else int(raw_port)
    except (TypeError, ValueError):
        raise ValidationError("SSH port must be a number", field="port")
    if not 1 <= port <= 65535:
        raise ValidationError("SSH port must be between 1 and 65535", field="port")
    raw_password, raw_secret = data.get("password"), data.get("secret")
    if raw_password is not None and not isinstance(raw_password, str):
        raise ValidationError("Password must be text", field="password")
    if raw_secret is not None and not isinstance(raw_secret, str):
        raise ValidationError("Enable secret must be text", field="secret")
    enabled = backup_enabled(data["backup_enabled"]) if "backup_enabled" in data else None
    return DeviceInput(name=name, ip=ip, device_type=device_type, username=username, command=command,
                       port=port, password=raw_password or None, secret=raw_secret or None, backup_enabled=enabled)


def backup_enabled(value):
    if type(value) is not bool:
        raise ValidationError("Choose whether configuration backups are enabled", field="backup_enabled")
    return value


def require_basics(data):
    if not data.ip:
        raise ValidationError("Enter the device IP address or hostname", field="ip")
    if not data.device_type:
        raise ValidationError("Choose the device type", field="device_type")


def check_saved_login(credential_id, actor):
    """Saved passwords are Admin-only (revealing one is audited). An Operator could otherwise point a saved
    login at a host of their own and let the backup send it there, so only an Admin may reuse one."""
    if credential_id not in (None, "") and not actor.is_admin:
        raise PermissionDenied(SAVED_LOGIN_ADMIN_ONLY)


def check_move(device, data, actor):
    """A non-administrator who moves a device to a new address or port must type its password again (and the
    enable secret, when one is saved): otherwise the backup would send the saved one to the new host."""
    if actor.is_admin or not device.moved_from(data):
        return
    need_secret = device.has_secret and data.secret is None
    if (device.has_password and data.password is None) or need_secret:
        raise PermissionDenied(NEW_ADDRESS_NEEDS_PASSWORD.format(
            secret=" and its enable secret" if need_secret else ""))


def parse_lines(text):
    """IPs separated by newline, comma, semicolon or space. A line with exactly 'ip name' sets the name."""
    out = []
    for line in (text or "").splitlines():
        tokens = [x for x in re.split(r"[,;\s]+", line.strip()) if x]
        if len(tokens) == 2 and is_single_ip(tokens[0]) and not is_single_ip(tokens[1]):
            out.append((tokens[0], tokens[1]))
        else:
            out += [(x, "") for x in tokens]
    return out


def import_skip_reason(ip, existing):
    """Why a pasted address cannot be added, or "" when it can."""
    if not is_valid_host(ip):
        return "not a valid IP address or hostname"
    if ip in existing:
        return "already in the device list"
    if is_special_use(ip):
        return "reserved / special-use address"
    return ""


def ip_sort_key(device):
    """IPv4 (numeric) < IPv6 (binary) < hostname (case-insensitive)."""
    try:
        addr = ipaddress.ip_address(device.ip)
        return (0 if addr.version == 4 else 1, addr.packed)
    except ValueError:
        return (2, device.ip.lower().encode("utf-8", errors="replace"))


# ---------- Device Inventory table: search, filter chips, sort and paging on the server ----------
PAGE_SIZES = (10, 50, 100)
INVENTORY_FILTERS = ("all", "online", "offline", "failed")
INVENTORY_SORTS = ("priority", "name", "ip", "ping", "status", "when")


def _vendor_label(device_type):
    vendor = VENDORS.get(ALIASES.get(device_type, device_type))
    return vendor.label if vendor else ""


def _matches(device, q):
    return any(q in (value or "").lower() for value in
               (device.name, device.ip, device.device_type, _vendor_label(device.device_type), device.username))


def _ping_of(device, ping):
    return ping.get(str(device.id)) if ping else None


def inventory_page(
    devices,
    ping=None,
    q="",
    flt="all",
    sort="priority",
    direction=1,
    page=1,
    size=10,
    *,
    hw_severity=None,
    hw_ip_severity=None,
):
    """One page of the Device Inventory table, as the page used to work it out in the browser.

    devices: every device in IP order (list_by_ip). ping: {"<id>": {"up", "ms"}} from the ping monitor's latest
    sweep, or None/{} when there is none yet (Online / Offline then match nothing and have no count).
    q: text in the name, address, type, vendor or username. flt: all | online | offline | failed.
    sort: priority (offline -> critical HW alarm -> failed backup -> warning HW alarm -> healthy newest first) |
    name | ip | ping | status | when; direction 1 or -1 (ties keep IP order). Returns {"rows", "ping", "total",
    "page", "pages", "size", "counts"}."""
    flt = flt if flt in INVENTORY_FILTERS else "all"
    sort = sort if sort in INVENTORY_SORTS else "priority"
    direction = -1 if direction == -1 else 1
    size = size if size in PAGE_SIZES else PAGE_SIZES[0]
    q = (q or "").strip().lower()
    hw_by_id = hw_severity or {}
    hw_by_ip = hw_ip_severity or {}
    up = lambda d: bool((_ping_of(d, ping) or {}).get("up"))
    down = lambda d: _ping_of(d, ping) is not None and not _ping_of(d, ping).get("up")
    failed = lambda d: getattr(d, "backup_enabled", True) and d.last_status == "FAILED"

    def _hw_rank(d):
        sevs = (hw_by_id.get(d.id), hw_by_ip.get(d.ip))
        if "critical" in sevs:
            return 1
        if "warning" in sevs:
            return 3
        return None

    def _priority_key(d):
        if down(d):
            return (0, d.id or 0)
        hr = _hw_rank(d)
        if hr == 1:
            return (1, d.id or 0)
        if failed(d):
            return (2, d.id or 0)
        if hr == 3:
            return (3, d.id or 0)
        return (4, -(d.id or 0))

    test = {"all": lambda d: True, "online": up, "offline": down, "failed": failed}[flt]
    found = [d for d in devices if test(d) and (not q or _matches(d, q))]
    if sort == "priority":
        found.sort(key=_priority_key)
    else:
        order = {d.id: i for i, d in enumerate(devices)}

        def key(d):
            if sort == "name":
                return (d.name or "\uffff").lower()
            if sort == "ip":
                return order.get(d.id, 0)
            if sort == "ping":
                p = _ping_of(d, ping)
                return -2 if p is None else ((p.get("ms") or 0) if p.get("up") else -1)
            if sort == "status":
                return (d.last_status or "") if getattr(d, "backup_enabled", True) else "PAUSED"
            return d.last_run.timestamp() if d.last_run else float("-inf")
        found.sort(key=key, reverse=direction == -1)
    pages = max(1, -(-len(found) // size))
    try:
        page = min(max(1, int(page)), pages)
    except (TypeError, ValueError):
        page = 1
    known = bool(ping)
    counts = {"all": len(devices), "failed": sum(1 for d in devices if failed(d)),
              "online": sum(1 for d in devices if up(d)) if known else None,
              "offline": sum(1 for d in devices if down(d)) if known else None}
    page_rows = found[(page - 1) * size:page * size]
    page_ping = {}
    for d in page_rows:
        p = _ping_of(d, ping)
        if p is not None:
            page_ping[str(d.id)] = {"up": bool(p.get("up")), "ms": p.get("ms")}
    return {"rows": page_rows, "ping": page_ping, "total": len(found), "page": page, "pages": pages,
            "size": size, "counts": counts, "found": found}
