"""RADIUS - rules: the access levels and what each grants per vendor, the NAS vendors, device groups, and what
the RADIUS forms may contain (user names, passwords, levels, devices, NAS batches). Pure Python; a bad value
raises domain.shared.errors.ValidationError with a message for the person."""
import ipaddress
import re

from domain.shared.addresses import is_single_ip as is_single_ip
from domain.shared.errors import ValidationError

# Reply attributes per access level. ":=" replaces whatever is there; "=" only adds an attribute that is not
# there yet (a read-only user then got super-admin on Huawei). Cisco-AVPair stays "+=": it is multi-valued and
# a device may need several pairs.
PROFILES = {
    "super-admin": [
        ("Cisco-AVPair", ":=", "shell:priv-lvl=15"),
        ("Huawei-Exec-Privilege", ":=", "15"),
        ("Mikrotik-Group", ":=", "full"),
        ("Juniper-Local-User-Name", ":=", "super-user"),
        ("Fortinet-Group-Name", ":=", "super_admin"),
    ],
    "read-write": [
        ("Cisco-AVPair", ":=", "shell:priv-lvl=7"),
        # Huawei: 0 visit, 1 monitor, 2 configuration, 3 management (3 = almost everything), so
        # "limited changes" is level 2. Super-admin 15 is capped to 3 on switches whose NAS Clients type
        # is "Huawei (levels 0-3)" by the dbms_huawei_levels FreeRADIUS policy.
        ("Huawei-Exec-Privilege", ":=", "2"),
        ("Mikrotik-Group", ":=", "write"),
        ("Juniper-Local-User-Name", ":=", "operator"),
        ("Fortinet-Group-Name", ":=", "rw_admin"),
    ],
    "read-only": [
        ("Cisco-AVPair", ":=", "shell:priv-lvl=1"),
        ("Huawei-Exec-Privilege", ":=", "1"),
        ("Mikrotik-Group", ":=", "read"),
        ("Juniper-Local-User-Name", ":=", "read-only"),
        ("Fortinet-Group-Name", ":=", "ro_admin"),
    ],
}
LEVELS = list(PROFILES)
VENDORS = [("cisco", "Cisco"), ("huawei", "Huawei (levels 0-15)"), ("huawei-3", "Huawei (levels 0-3 only)"),
           ("mikrotik", "MikroTik"), ("juniper", "Juniper"), ("fortinet", "Fortinet"), ("bdcom", "BDCOM"),
           ("arista", "Arista"), ("comware", "HPE Comware / H3C"), ("vsol", "V-SOL"), ("omada", "TP-Link Omada"), ("dell", "Dell"), ("other", "Other")]
VENDOR_KEYS = {key for key, _ in VENDORS}
ROLE_SUGGESTIONS = ["Core router", "Distribution router", "Core switch", "Access switch", "Other"]
ROLE_MAX_LEN = 50
MAX_NAS_BATCH = 200
# Widest network one NAS Clients entry may cover. Every entry is opened in the firewall for RADIUS and syslog
# (deploy/radius/vault-radius-firewall) and trusted by the syslog receiver, so a typo such as 10.0.0.1/1
# would open both to half of the internet.
NAS_MIN_PREFIX = {4: 8, 6: 32}
_USERNAME = re.compile(r"^[A-Za-z0-9._@-]{1,64}\Z")


# ---------- form values ----------
def text(data, key, limit):
    """A trimmed text field; ValidationError when longer than `limit`."""
    value = data.get(key, "")
    value = value.strip() if isinstance(value, str) else ""
    if len(value) > limit:
        raise ValidationError(f"{key.capitalize()} can be at most {limit} characters", field=key)
    return value


def username(value):
    if not _USERNAME.match(value or "") or not value.strip("."):
        raise ValidationError("Username can use letters, numbers and . _ @ - only (1–64 characters)", field="username")
    return value


def password(data, required):
    """The typed password; "" when it may be left empty (keep the current one)."""
    value = data.get("password", "")
    value = value if isinstance(value, str) else ""
    if not value and not required:
        return ""
    if len(value) < 8:
        raise ValidationError("Password must be at least 8 characters", field="password")
    if len(value) > 253:
        raise ValidationError("Password can be at most 253 characters", field="password")
    return value


def level(data):
    value = data.get("level", "")
    if not isinstance(value, str) or value not in PROFILES:
        raise ValidationError("Choose a valid access level", field="level")
    return value


def vendor(value):
    if not isinstance(value, str) or value not in VENDOR_KEYS:
        raise ValidationError("Choose a valid vendor", field="vendor")
    return value


def _ip_sort_key(value):
    try:
        addr = ipaddress.ip_address(value)
        return (0, addr.version, int(addr), "")
    except ValueError:
        return (1, 0, 0, str(value))


def devices(data, known):
    """The switch addresses picked in the form, sorted. An empty list grants no individual devices. `known`: the single-address NAS
    Clients entries that may be picked."""
    raw = data.get("devices", [])
    if not isinstance(raw, list) or not all(isinstance(ip, str) for ip in raw):
        raise ValidationError("Choose the devices from the list")
    ips = sorted(set(raw), key=_ip_sort_key)
    unknown = [ip for ip in ips if ip not in known]
    if unknown:
        raise ValidationError(f"Not a single-address RADIUS device: {unknown[0]}")
    return ips


def device_groups(data):
    """The device groups picked in the form (free text, compared without case); [] = none."""
    raw = data.get("types", [])
    if not isinstance(raw, list) or not all(isinstance(t, str) for t in raw):
        raise ValidationError("Choose the Device Groups from the list")
    out, seen = [], set()
    for t in raw:
        t = t.strip()
        if not t or t.lower() in seen:
            continue
        if len(t) > ROLE_MAX_LEN:
            raise ValidationError(f"Device Group can be at most {ROLE_MAX_LEN} characters")
        seen.add(t.lower())
        out.append(t)
    return out


def access_mode(data, devices_, groups):
    """Empty lists alone must never expand access, including requests from older clients."""
    mode = data.get("access_mode", "restricted" if devices_ or groups else None)
    if mode not in ("none", "restricted", "all") or (mode == "restricted") != bool(devices_ or groups):
        raise ValidationError("Choose specific devices, all devices or no access explicitly.")
    return mode


def scope(devices_, groups=(), *, allow_all=False):
    """How the audit line names a user's access: "all devices" or "only type Core router, 10.0.0.1"."""
    if not devices_ and not groups:
        return "all devices" if allow_all else "no devices"
    return "only " + ", ".join([f"type {t}" for t in groups] + list(devices_))


# ---------- device groups ----------
def clean_role(role):
    """A device group is free text: trimmed, capped, "" falls back to "Other"."""
    return (role or "").strip()[:ROLE_MAX_LEN] or "Other"


def checked_role(role, known):
    """The group as stored: its existing spelling when one matches without case (`known`), else the text with a
    capital first letter - one group never appears twice in different cases."""
    if len(role or "") > ROLE_MAX_LEN:
        raise ValidationError(f"Device Group can be at most {ROLE_MAX_LEN} characters", field="role")
    role = clean_role(role)
    return next((k for k in known if k.lower() == role.lower()), role[:1].upper() + role[1:])


def role_choices(stored):
    """Drop-down suggestions: the built-in list plus every custom group already typed (one per spelling)."""
    out, seen = list(ROLE_SUGGESTIONS), {r.lower() for r in ROLE_SUGGESTIONS}
    for role in sorted(set(stored), key=lambda r: (r.lower(), r)):     # "Lab" before "lab", every time
        if role and role.lower() not in seen:
            seen.add(role.lower())
            out.append(role)
    return out


# ---------- NAS Clients ----------
def split_list(text_):
    """"10.0.0.1, 10.0.0.2" (commas, semicolons or new lines) -> ["10.0.0.1", "10.0.0.2"]."""
    return [part.strip() for part in re.split(r"[,;\n]+", text_ or "") if part.strip()]


def nas_batch(addresses_text, names_text, vendor_, secret="", description=""):
    """Check a NAS Clients form (one device or several) -> [(address, name)]. One bad entry saves nothing.
    With no names the addresses are the names; an empty secret is generated later."""
    vendor(vendor_)
    addresses, names = split_list(addresses_text), split_list(names_text)
    if not addresses:
        raise ValidationError("Enter the device IP address, or several separated by commas", field="nasname")
    if len(addresses) > MAX_NAS_BATCH:
        raise ValidationError(f"Add at most {MAX_NAS_BATCH} devices at once", field="nasname")
    if names and len(names) != len(addresses):
        raise ValidationError(f"You entered {len(addresses)} address{'es' if len(addresses) != 1 else ''} and "
                              f"{len(names)} name{'s' if len(names) != 1 else ''}. Give one name per address, in "
                              "the same order, or leave Name empty to use the addresses as names.", field="name")
    normalized = []
    for addr in addresses:
        if len(addr) > 128:
            raise ValidationError(f"Address is too long: {addr[:40]}...", field="nasname")
        try:
            net = ipaddress.ip_network(addr, strict=False)
        except ValueError:
            raise ValidationError(f"Not a valid device IP or network: {addr}", field="nasname") from None
        if net.prefixlen < NAS_MIN_PREFIX[net.version]:
            raise ValidationError(f"Network is too wide: {addr}. Use /{NAS_MIN_PREFIX[net.version]} or smaller "
                                  "(every NAS entry is opened in the firewall for RADIUS and syslog)", field="nasname")
        if (net.is_loopback or net.is_multicast or net.is_link_local or net.is_reserved
                or net.network_address.is_unspecified):
            raise ValidationError(f"Not a device address: {addr} (loopback, multicast, link-local or reserved)",
                                  field="nasname")
        normalized.append(str(net.network_address) if net.prefixlen == net.max_prefixlen else net.with_prefixlen)
    names = names or [a[:32] for a in normalized]
    for name in names:
        if len(name) > 32:
            raise ValidationError(f"Name can be at most 32 characters: {name}", field="name")
    if secret and len(secret) < 12:
        raise ValidationError("Shared secret must be at least 12 characters (leave it empty to generate a strong one)", field="secret")
    if any(ch in secret for ch in ('"', "'", "\\")) or any(ord(ch) < 32 for ch in secret):
        raise ValidationError("Shared secret cannot contain quotes, backslashes, or control characters", field="secret")
    if len(secret) > 60:
        raise ValidationError("Shared secret can be at most 60 characters", field="secret")
    if len(description) > 200:
        raise ValidationError("Description can be at most 200 characters", field="description")
    return list(zip(normalized, names))


# ---------- station ids as FreeRADIUS stores them ----------
_SQL_ESCAPE = re.compile(r"=([0-9A-Fa-f]{2})")
STATION_MAX = 64


def readable_station(value):
    """Called- / Calling-Station-Id as text a person can read, or "" when it is not text.

    rlm_sql stores every byte outside its safe set as "=XX" (hex). Some devices (Huawei, for one) send these
    attributes as raw binary - 0xFF filler, a packed address - which then shows as "=FF=FF=FF..." across the
    whole page. The escapes are undone; a value that is still not printable text is dropped."""
    text = str(value or "").strip()
    if "=" in text:
        try:
            raw = _SQL_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
        except ValueError:
            return ""
        if any(not (32 <= ord(c) < 127) for c in raw):
            return ""
        text = raw.strip()
    if any(not c.isprintable() for c in text):
        return ""
    return text[:STATION_MAX]
