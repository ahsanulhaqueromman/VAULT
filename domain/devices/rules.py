"""Devices - business rules: validation and who may do what. Pure functions, no I/O, no Django."""
import ipaddress
import re

from domain.devices.command_policy import command_problem
from domain.devices.entities import DeviceInput
from domain.devices.vendors import ALIASES, HOSTRX, VENDORS
from domain.shared.errors import PermissionDenied, ValidationError

IPLIKE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
NAME_MAX, COMMAND_MAX = 100, 500

SAVED_LOGIN_ADMIN_ONLY = "Only an administrator can use a saved login. Type the username and password instead."
NEW_ADDRESS_NEEDS_PASSWORD = ("To change the address or SSH port, type the device's password again{secret} "
                              "(or ask an administrator). The saved one is only sent to the address it was saved for.")


def is_special_use(value):
    """True for literal loopback, link-local, multicast, unspecified or reserved IP addresses."""
    try:
        a = ipaddress.ip_address(value)
    except ValueError:
        return False          # a hostname: checked at connect time by core.netguard
    return a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved


def _text(data, key):
    value = data.get(key)
    return value.strip() if isinstance(value, str) else ""


def validate(data):
    """A device payload from the browser -> DeviceInput, or ValidationError. Empty password / secret = keep."""
    data = data or {}
    ip, command = _text(data, "ip"), _text(data, "command")
    name, username = _text(data, "name"), _text(data, "username")
    device_type = _text(data, "device_type")
    if ip and not HOSTRX.match(ip):
        raise ValidationError("IP address or hostname is not valid", field="ip")
    if ip and is_special_use(ip):
        raise ValidationError("This address is loopback or special-use and cannot be backed up", field="ip")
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
    try:
        port = int(data.get("port") or 22)
    except (TypeError, ValueError):
        raise ValidationError("SSH port must be a number", field="port")
    if not 1 <= port <= 65535:
        raise ValidationError("SSH port must be between 1 and 65535", field="port")
    return DeviceInput(name=name, ip=ip, device_type=device_type, username=username, command=command,
                       port=port, password=data.get("password") or None, secret=data.get("secret") or None)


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
        if len(tokens) == 2 and IPLIKE.match(tokens[0]) and not IPLIKE.match(tokens[1]):
            out.append((tokens[0], tokens[1]))
        else:
            out += [(x, "") for x in tokens]
    return out


def import_skip_reason(ip, existing):
    """Why a pasted address cannot be added, or "" when it can."""
    if not HOSTRX.match(ip):
        return "not a valid IP address or hostname"
    if ip in existing:
        return "already in the device list"
    if is_special_use(ip):
        return "reserved / special-use address"
    return ""


def ip_sort_key(device):
    """10.1.0.2 sorts before 10.1.0.10 (numeric order, not text order)."""
    parts = device.ip.split(".")
    return (0, [int(x) for x in parts]) if len(parts) == 4 and all(x.isdigit() for x in parts) else (1, device.ip)
