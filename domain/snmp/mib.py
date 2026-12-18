"""Standard SNMP MIB OID constants and pure-Python parsers (SNMPv2-MIB, ENTITY-MIB, IF-MIB, LLDP, CDP)."""
from dataclasses import dataclass
import re

from domain.snmp.codec import END_OF_MIB, NO_SUCH
from domain.snmp.entities import InterfaceRow, NeighborRow
from domain.snmp.rules import DEFAULT_TEMP_THRESHOLD

# ---------- SNMPv2-MIB system group ----------
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

SYSTEM_OIDS = (
    OID_SYS_DESCR,
    OID_SYS_OBJECT_ID,
    OID_SYS_UPTIME,
    OID_SYS_CONTACT,
    OID_SYS_NAME,
    OID_SYS_LOCATION,
)

# ---------- ENTITY-MIB (RFC 6933) entPhysicalTable ----------
OID_ENT_PHYSICAL_CLASS = "1.3.6.1.2.1.47.1.1.1.1.5"       # 3 = chassis, 5 = container, 9 = module
OID_ENT_PHYSICAL_DESCR = "1.3.6.1.2.1.47.1.1.1.1.2"
OID_ENT_PHYSICAL_SOFT_REV = "1.3.6.1.2.1.47.1.1.1.1.10"
OID_ENT_PHYSICAL_SERIAL = "1.3.6.1.2.1.47.1.1.1.1.11"
OID_ENT_PHYSICAL_MODEL = "1.3.6.1.2.1.47.1.1.1.1.13"

# ---------- IF-MIB (ifTable + ifXTable) ----------
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_MTU = "1.3.6.1.2.1.2.2.1.4"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_PHYS_ADDR = "1.3.6.1.2.1.2.2.1.6"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"

OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"

# ---------- LLDP-MIB (1.0.8802.1.1.2.1.4) ----------
OID_LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
OID_LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
OID_LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
OID_LLDP_REM_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"
OID_LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
OID_LLDP_REM_SYS_DESC = "1.0.8802.1.1.2.1.4.1.1.10"
OID_LLDP_REM_MAN_ADDR_IF = "1.0.8802.1.1.2.1.4.2.1.3"

# ---------- CISCO-CDP-MIB (1.3.6.1.4.1.9.9.23.1.2.1.1) ----------
OID_CDP_CACHE_ADDR = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
OID_CDP_CACHE_VERSION = "1.3.6.1.4.1.9.9.23.1.2.1.1.5"
OID_CDP_CACHE_DEVICE_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
OID_CDP_CACHE_DEVICE_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
OID_CDP_CACHE_PLATFORM = "1.3.6.1.4.1.9.9.23.1.2.1.1.8"

# ---------- Power Supply (PSU) MIBs ----------
OID_CISCO_PSU_DESCR = "1.3.6.1.4.1.9.9.13.1.5.1.2"
OID_CISCO_PSU_STATE = "1.3.6.1.4.1.9.9.13.1.5.1.3"
OID_CISCO_FRU_PSU_OPER = "1.3.6.1.4.1.9.9.117.1.1.2.1.2"
OID_HW_DEV_PSU_STATUS = "1.3.6.1.4.1.2011.6.3.3.2.1.2"
OID_HW_ENT_OPER_STATUS = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.2"
OID_JNX_OP_DESCR = "1.3.6.1.4.1.2636.3.1.13.1.5"
OID_JNX_OP_STATE = "1.3.6.1.4.1.2636.3.1.13.1.6"
OID_MT_PSU1 = "1.3.6.1.4.1.14988.1.1.3.15.0"
OID_MT_PSU2 = "1.3.6.1.4.1.14988.1.1.3.16.0"
OID_MT_GAUGE_NAME = "1.3.6.1.4.1.14988.1.1.3.100.1.2"
OID_MT_GAUGE_VAL = "1.3.6.1.4.1.14988.1.1.3.100.1.3"
OID_FG_SENSOR_NAME = "1.3.6.1.4.1.12356.101.4.3.2.1.2"
OID_FG_SENSOR_ALARM = "1.3.6.1.4.1.12356.101.4.3.2.1.4"
OID_HH3C_ENT_ERR = "1.3.6.1.4.1.25506.2.6.1.1.1.1.19"
OID_ENT_STATE_OPER = "1.3.6.1.2.1.131.1.1.1.3"

# ---------- CPU Utilization (%) MIBs ----------
OID_CISCO_CPU_5M_REV = "1.3.6.1.4.1.9.9.109.1.1.1.1.8"
OID_CISCO_CPU_1M_REV = "1.3.6.1.4.1.9.9.109.1.1.1.1.7"
OID_CISCO_CPU_5M = "1.3.6.1.4.1.9.9.109.1.1.1.1.5"
OID_HW_ENT_CPU = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5"
OID_JNX_OP_CPU = "1.3.6.1.4.1.2636.3.1.13.1.8"
OID_FG_CPU = "1.3.6.1.4.1.12356.101.4.1.3.0"
OID_HH3C_ENT_CPU = "1.3.6.1.4.1.25506.2.6.1.1.1.1.6"
OID_BDCOM_CPU_5M = "1.3.6.1.4.1.3320.9.109.1.1.1.1.5"
OID_BDCOM_CPU_1M = "1.3.6.1.4.1.3320.9.109.1.1.1.1.4"
OID_HR_CPU_LOAD = "1.3.6.1.2.1.25.3.3.1.2"

# ---------- Temperature (°C) MIBs ----------
OID_CISCO_TEMP_DESCR = "1.3.6.1.4.1.9.9.13.1.3.1.2"
OID_CISCO_TEMP_VAL = "1.3.6.1.4.1.9.9.13.1.3.1.3"
OID_CISCO_TEMP_THRESHOLD = "1.3.6.1.4.1.9.9.13.1.3.1.4"
OID_CISCO_TEMP_STATE = "1.3.6.1.4.1.9.9.13.1.3.1.6"

OID_CISCO_SENSOR_TYPE = "1.3.6.1.4.1.9.9.91.1.1.1.1.1"
OID_CISCO_SENSOR_SCALE = "1.3.6.1.4.1.9.9.91.1.1.1.1.2"
OID_CISCO_SENSOR_PREC = "1.3.6.1.4.1.9.9.91.1.1.1.1.3"
OID_CISCO_SENSOR_VAL = "1.3.6.1.4.1.9.9.91.1.1.1.1.4"
OID_CISCO_SENSOR_STATUS = "1.3.6.1.4.1.9.9.91.1.1.1.1.5"
OID_CISCO_SENSOR_THRESH_SEV = "1.3.6.1.4.1.9.9.91.1.2.1.1.2"
OID_CISCO_SENSOR_THRESH_REL = "1.3.6.1.4.1.9.9.91.1.2.1.1.3"
OID_CISCO_SENSOR_THRESH_VAL = "1.3.6.1.4.1.9.9.91.1.2.1.1.4"
OID_CISCO_SENSOR_THRESH_EVAL = "1.3.6.1.4.1.9.9.91.1.2.1.1.5"

OID_HW_ENT_TEMP = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.11"
OID_HW_ENT_TEMP_THRESH = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.12"
OID_JNX_OP_TEMP = "1.3.6.1.4.1.2636.3.1.13.1.7"
OID_MT_TEMP = "1.3.6.1.4.1.14988.1.1.3.10.0"
OID_MT_CPU_TEMP = "1.3.6.1.4.1.14988.1.1.3.11.0"
OID_MT_GAUGE_TYPE = "1.3.6.1.4.1.14988.1.1.3.100.1.4"
OID_FG_SENSOR_VAL = "1.3.6.1.4.1.12356.101.4.3.2.1.3"
OID_HH3C_ENT_TEMP = "1.3.6.1.4.1.25506.2.6.1.1.1.1.12"

OID_ENT_SENSOR_TYPE = "1.3.6.1.2.1.99.1.1.1.1"
OID_ENT_SENSOR_SCALE = "1.3.6.1.2.1.99.1.1.1.2"
OID_ENT_SENSOR_PREC = "1.3.6.1.2.1.99.1.1.1.3"
OID_ENT_SENSOR_VAL = "1.3.6.1.2.1.99.1.1.1.4"
OID_ENT_SENSOR_STATUS = "1.3.6.1.2.1.99.1.1.1.5"

IF_STATUS_MAP = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}

# IANAifType values for physical Ethernet / FastEthernet / GigabitEthernet / optical / PON ports.
PHYSICAL_IF_TYPES = {6, 62, 69, 117, 161, 250}
_VIRTUAL_NAME_PREFIXES = (
    "lo", "null", "vlan", "vl", "vlanif", "irb", "bdi", "svi", "loopback", "tunnel", "tun", "mgmt",
    "meth", "inloopback", "register", "stack", "nve", "vxlan", "br-", "bridge", "docker", "veth",
    "port-channel", "po", "ae", "eth-trunk", "bundle", "lag", "unrouted", "cpu", "virtual", "console",
    "efp", "serviceinstance", "voip-null", "vti", "gre", "lsi", "cpp", "eobc", "stacksub",
)
_VIRTUAL_SHORT_RE = re.compile(r"^(?:lo|nu|vi|tu|bd|bdi|vl|po|ae|pw)\d", re.I)
_INTERNAL_SUBLAYER_RE = re.compile(
    r"(?:-mpls\s+layer|-aal5\s+layer|-atm\s+subif|-sig\b|^unrouted\s+vlan|^stacksub|^eobc|^control\s*plane|^voip-null)",
    re.I,
)


def is_internal_sublayer(name: str, descr: str) -> bool:
    """Return True for internal IF-MIB protocol sub-layers that duplicate or clutter physical ports."""
    for text in ((name or "").strip(), (descr or "").strip()):
        if text and _INTERNAL_SUBLAYER_RE.search(text):
            return True
    return False


def is_valid_val(val) -> bool:
    return val is not None and val is not NO_SUCH and val is not END_OF_MIB


def decode_text(val, max_len: int = 255) -> str:
    """Convert raw SNMP OCTET STRING bytes (or scalar) into clean single-line text."""
    if not is_valid_val(val):
        return ""
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val).split(b"\x00", 1)[0]
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(val)
    text = re.sub(r"[\r\n\t]+", " ", text).strip()
    return text[:max_len]


def format_mac(val) -> str:
    if not is_valid_val(val):
        return ""
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
        if len(b) == 6:
            return ":".join(f"{x:02x}" for x in b)
        if len(b) > 0 and all(32 <= x <= 126 for x in b):
            return b.decode("ascii", errors="ignore").strip()
        return ""
    return str(val).strip()


def oid_suffix(oid: str, prefix: str) -> str:
    p = prefix.rstrip(".") + "."
    return oid[len(p):] if oid.startswith(p) else ""


def _int_val(val, default: int = 0) -> int:
    if not is_valid_val(val):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def parse_os_from_sysdescr(sys_descr: str) -> str:
    """Extract a concise OS / firmware version string from SNMP sysDescr."""
    s = (sys_descr or "").strip()
    if not s:
        return ""
    patterns = (
        r"Cisco IOS(?:\s+XE)? Software[^,]*,\s*Version\s+([^,\s]+)",
        r"Cisco Nexus Operating System \(NX-OS\) Software.*?version\s+([^\s,]+)",
        r"VRP \(R\) software,\s*Version\s+([^\s,]+(?:\s*\([^)]+\))?)",
        r"JUNOS\s+([^\s,\]]+)",
        r"RouterOS\s+([^\s,]+)",
        r"FortiGate[^\s]*\s+(v[^\s,]+)",
        r"FortiSwitch[^\s]*\s+(v[^\s,]+)",
        r"Arista Networks EOS version\s+([^\s,]+)",
        r"Comware Software,\s*Version\s+([^,\s]+)",
        r"Version\s+([0-9A-Za-z().\-_]+)",
    )
    for pat in patterns:
        m = re.search(pat, s, re.IGNORECASE)
        if m:
            return m.group(1).strip()[:160]
    first = s.split(",", 1)[0].strip()
    return first[:160]


_GENERIC_MODEL_NAMES = {
    "chassis", "switch", "router", "huawei", "cisco", "juniper", "mikrotik", "fortinet",
    "device", "frame", "backplane", "system", "unknown", "n/a", "none", "null",
}


def is_generic_model_name(name: str) -> bool:
    """True when an ENTITY-MIB model string is empty or just a generic label (e.g. 'Chassis')."""
    clean = re.sub(r"\s+", " ", (name or "").strip()).lower()
    return not clean or clean in _GENERIC_MODEL_NAMES


def parse_model_from_sysdescr(sys_descr: str) -> str:
    """Fallback model extractor from SNMP sysDescr for Huawei VRP and other platforms."""
    s = re.sub(r"[\r\n\t]+", " ", (sys_descr or "").strip())
    if not s:
        return ""

    # 1. Huawei VRP banner prefix (e.g. "S5720-28X-LI-AC Huawei Versatile Routing Platform...")
    m_hw_pre = re.search(r"^(.*?)\s+Huawei\s+Versatile\s+Routing\s+Platform", s, re.I)
    if m_hw_pre:
        cand = m_hw_pre.group(1).strip(" ,")
        cand = re.sub(r"^(?:HUAWEI|Quidway)\s+", "", cand, flags=re.I)
        cand = re.sub(
            r"(?:\s+(?:Terabit\s+Routing\s+Switch|Routing\s+Switch|Switch|Router|Series))+$",
            "",
            cand,
            flags=re.I,
        ).strip(" ,")
        if cand and any(ch.isdigit() for ch in cand) and not is_generic_model_name(cand):
            return cand[:160]

    # 2. Huawei VRP parenthesized product tag (e.g. "Version 8.210 (NE40E V800R021C00)")
    m_hw_ver = re.search(r"VRP\s*\(R\)\s*software,\s*Version\s+[^\s(]+\s*\(([^)]+?)\s+V\d+R\d+", s, re.I)
    if m_hw_ver:
        cand = m_hw_ver.group(1).strip(" ,")
        if cand and any(ch.isdigit() for ch in cand) and not is_generic_model_name(cand):
            return cand[:160]

    # 3. Huawei family token fallback anywhere inside sysDescr
    if "huawei" in s.lower() or "quidway" in s.lower():
        m_hw_tok = re.search(r"\b((?:S|CE|NE|AR|USG|MA|EA|ATN|PTN|OSN)\d[A-Za-z0-9\-/]*)\b", s)
        if m_hw_tok and not is_generic_model_name(m_hw_tok.group(1)):
            return m_hw_tok.group(1)[:160]

    # 4. MikroTik / Juniper / Arista / HPE / Cisco IOS
    patterns = (
        r"^RouterOS\s+([A-Za-z0-9][A-Za-z0-9\-+/.]*)",
        r"Juniper Networks,\s*Inc\.\s+([A-Za-z0-9][A-Za-z0-9\-_/]*)",
        r"running on an?\s+Arista Networks\s+([A-Za-z0-9][A-Za-z0-9\-_/]*)",
        r"\b(?:HPE|HP|H3C)\s+([A-Z]?\d{3,5}[A-Za-z0-9\-+]*)",
        r"Cisco IOS(?:\s+XE)? Software[^,]*,\s*([A-Za-z0-9][A-Za-z0-9\-/]+)\s+Software\b",
    )
    for pat in patterns:
        m = re.search(pat, s, re.I)
        if m:
            tok = m.group(1).strip(" ,")
            if tok and any(ch.isdigit() for ch in tok) and not is_generic_model_name(tok):
                return tok[:160]
    return ""


def extract_entity_chassis(classes: dict, models: dict, serials: dict, soft_revs: dict, descrs: dict) -> dict:
    """Pick the primary chassis (entPhysicalClass == 3) or first populated entity record."""
    all_idx = sorted(
        set(classes) | set(models) | set(serials) | set(soft_revs),
        key=lambda x: (0 if classes.get(x) == 3 else 1, int(x) if str(x).isdigit() else 999999),
    )
    model, serial, os_rev = "", "", ""
    for idx in all_idx:
        cls = classes.get(idx)
        m = decode_text(models.get(idx), 160)
        sn = decode_text(serials.get(idx), 120)
        sr = decode_text(soft_revs.get(idx), 160)
        d = decode_text(descrs.get(idx), 160)
        if cls == 3:
            cand = m if (m and not is_generic_model_name(m)) else (d if (d and not is_generic_model_name(d)) else (m or d))
            if not model or (is_generic_model_name(model) and cand and not is_generic_model_name(cand)):
                model = cand
            serial = serial or sn
            os_rev = os_rev or sr
            if model and not is_generic_model_name(model) and serial:
                break
        else:
            if (not model or is_generic_model_name(model)) and m and not is_generic_model_name(m):
                model = m
            elif not model and m:
                model = m
            if not serial and sn:
                serial = sn
            if not os_rev and sr:
                os_rev = sr
    return {"model_name": model, "serial_number": serial, "os_version": os_rev}


def is_physical_interface(if_type: int, name: str, descr: str) -> bool:
    if if_type not in PHYSICAL_IF_TYPES:
        return False
    if is_internal_sublayer(name, descr):
        return False
    cands = [s for s in ((name or "").strip().lower(), (descr or "").strip().lower()) if s]
    if not cands:
        return True
    for cand in cands:
        if any(cand.startswith(p) for p in _VIRTUAL_NAME_PREFIXES) or _VIRTUAL_SHORT_RE.match(cand):
            return False
        if "." in cand or "serviceinstance" in cand or "bridge-domain" in cand:
            return False
    return True


def summarize_ports(if_types: dict, oper_statuses: dict, if_names: dict = None, if_descrs: dict = None) -> tuple:
    """Count physical ports and active (up) physical ports -> (port_count, ports_up)."""
    if_names = if_names or {}
    if_descrs = if_descrs or {}
    indices = set(if_types) | set(oper_statuses)
    total = 0
    up = 0
    for idx in indices:
        t = _int_val(if_types.get(idx), 0)
        name = decode_text(if_names.get(idx), 80)
        descr = decode_text(if_descrs.get(idx), 80)
        if is_physical_interface(t, name, descr):
            total += 1
            if _int_val(oper_statuses.get(idx), 2) == 1:
                up += 1
    return total, up


def parse_interfaces(columns: dict) -> list:
    """Assemble sorted list[InterfaceRow] from walked IF-MIB column dicts keyed by ifIndex."""
    descrs = columns.get("descr", {})
    names = columns.get("name", {})
    aliases = columns.get("alias", {})
    types = columns.get("type", {})
    mtus = columns.get("mtu", {})
    speeds = columns.get("speed", {})
    high_speeds = columns.get("high_speed", {})
    macs = columns.get("mac", {})
    admins = columns.get("admin", {})
    opers = columns.get("oper", {})
    in_errs = columns.get("in_errors", {})
    out_errs = columns.get("out_errors", {})
    in_discs = columns.get("in_discards", {})
    out_discs = columns.get("out_discards", {})

    indices = set(descrs) | set(names) | set(opers)
    rows = []
    for raw_idx in sorted(indices, key=lambda k: int(k) if str(k).isdigit() else 999999):
        if not str(raw_idx).isdigit():
            continue
        idx = int(raw_idx)
        descr = decode_text(descrs.get(raw_idx), 120)
        name = decode_text(names.get(raw_idx), 80) or descr or f"if{idx}"
        if is_internal_sublayer(name, descr):
            continue
        alias = decode_text(aliases.get(raw_idx), 160)
        if_type = _int_val(types.get(raw_idx), 0)
        admin = IF_STATUS_MAP.get(_int_val(admins.get(raw_idx), 0), "unknown")
        oper = IF_STATUS_MAP.get(_int_val(opers.get(raw_idx), 0), "unknown")
        hs = _int_val(high_speeds.get(raw_idx), 0)
        sp = _int_val(speeds.get(raw_idx), 0)
        speed_mbps = hs if hs > 0 else (sp // 1_000_000 if sp >= 1_000_000 else 0)
        mtu = _int_val(mtus.get(raw_idx), 0)
        mac = format_mac(macs.get(raw_idx))
        rows.append(
            InterfaceRow(
                index=idx,
                name=name,
                descr=descr,
                alias=alias,
                if_type=if_type,
                admin_status=admin,
                oper_status=oper,
                speed_mbps=speed_mbps,
                mtu=mtu,
                mac=mac,
                in_errors=_int_val(in_errs.get(raw_idx), 0),
                out_errors=_int_val(out_errs.get(raw_idx), 0),
                in_discards=_int_val(in_discs.get(raw_idx), 0),
                out_discards=_int_val(out_discs.get(raw_idx), 0),
                is_physical=is_physical_interface(if_type, name, descr),
            )
        )
    return rows


def _lldp_port_key(suffix: str):
    parts = suffix.split(".")
    if len(parts) >= 3:
        return parts[1], ".".join(parts[:3])  # (local_port_num, timeMark.locPort.remIdx)
    return "", suffix


def parse_lldp_neighbors(
    loc_port_ids: dict,
    loc_port_descs: dict,
    rem_sys_names: dict,
    rem_port_ids: dict,
    rem_port_descs: dict,
    rem_sys_descs: dict,
    rem_man_addrs: dict,
    if_names: dict = None,
) -> list:
    """Parse LLDP-MIB remote tables into list[NeighborRow]."""
    if_names = if_names or {}
    # Map (timeMark, locPort, remIdx) -> management IPv4
    man_ips = {}
    for suffix in rem_man_addrs:
        parts = suffix.split(".")
        # <timeMark>.<locPort>.<remIdx>.<addrSubtype=1>.<addrLen=4>.a.b.c.d
        if len(parts) >= 9 and parts[3] == "1" and parts[4] == "4":
            key = ".".join(parts[:3])
            ip_parts = parts[5:9]
            if all(p.isdigit() and 0 <= int(p) <= 255 for p in ip_parts):
                man_ips.setdefault(key, ".".join(ip_parts))

    all_keys = sorted(set(rem_sys_names) | set(rem_port_ids) | set(rem_port_descs))
    rows = []
    for key in all_keys:
        loc_num, _ = _lldp_port_key(key)
        local_port = (
            decode_text(loc_port_ids.get(loc_num), 80)
            or decode_text(loc_port_descs.get(loc_num), 80)
            or decode_text(if_names.get(loc_num), 80)
            or (f"Port {loc_num}" if loc_num else "")
        )
        remote_device = decode_text(rem_sys_names.get(key), 120)
        remote_port = decode_text(rem_port_ids.get(key), 80) or decode_text(rem_port_descs.get(key), 80)
        remote_descr = decode_text(rem_sys_descs.get(key), 160)
        if not (remote_device or remote_port):
            continue
        rows.append(
            NeighborRow(
                protocol="LLDP",
                local_port=local_port,
                remote_device=remote_device or "Unknown",
                remote_port=remote_port,
                remote_ip=man_ips.get(key, ""),
                remote_descr=remote_descr,
            )
        )
    return rows


def _decode_cdp_ip(val) -> str:
    if not is_valid_val(val):
        return ""
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
        if len(b) == 4:
            return ".".join(str(x) for x in b)
    if isinstance(val, str) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", val.strip()):
        return val.strip()
    return ""


def parse_cdp_neighbors(
    device_ids: dict,
    device_ports: dict,
    platforms: dict,
    addrs: dict,
    versions: dict,
    if_names: dict = None,
) -> list:
    """Parse CISCO-CDP-MIB cdpCacheTable (indexed by <ifIndex>.<deviceIndex>) into list[NeighborRow]."""
    if_names = if_names or {}
    all_keys = sorted(set(device_ids) | set(device_ports))
    rows = []
    for key in all_keys:
        if_idx = key.split(".", 1)[0]
        local_port = decode_text(if_names.get(if_idx), 80) or f"if{if_idx}"
        remote_device = decode_text(device_ids.get(key), 120)
        remote_port = decode_text(device_ports.get(key), 80)
        plat = decode_text(platforms.get(key), 80)
        ver = decode_text(versions.get(key), 120)
        remote_descr = f"{plat} · {ver}".strip(" ·") if (plat or ver) else ""
        if not (remote_device or remote_port):
            continue
        rows.append(
            NeighborRow(
                protocol="CDP",
                local_port=local_port,
                remote_device=remote_device or "Unknown",
                remote_port=remote_port,
                remote_ip=_decode_cdp_ip(addrs.get(key)),
                remote_descr=remote_descr[:160],
            )
        )
    return rows


# ---------- Vendor detection + PSU & CPU parsers ----------
_SYSOID_VENDORS = (
    ("1.3.6.1.4.1.9.", "cisco"),
    ("1.3.6.1.4.1.2011.", "huawei"),
    ("1.3.6.1.4.1.2636.", "juniper"),
    ("1.3.6.1.4.1.14988.", "mikrotik"),
    ("1.3.6.1.4.1.12356.", "fortinet"),
    ("1.3.6.1.4.1.25506.", "hpe"),
    ("1.3.6.1.4.1.3320.", "bdcom"),
    ("1.3.6.1.4.1.30065.", "arista"),
)


def vendor_from_sysoid(sys_object_id: str) -> str:
    """Identify vendor family from sysObjectID prefix -> cisco|huawei|juniper|mikrotik|fortinet|hpe|bdcom|arista|generic."""
    s = (sys_object_id or "").strip().lstrip(".")
    for prefix, vendor in _SYSOID_VENDORS:
        if s.startswith(prefix):
            return vendor
    return "generic"


def _sorted_idx(keys):
    return sorted(keys, key=lambda k: tuple(int(p) if p.isdigit() else 999999 for p in str(k).split(".")))


def _format_psu_result(entries) -> tuple:
    """entries: list of (label, is_on) -> (psu_total, psu_on, psu_detail)."""
    if not entries:
        return 0, 0, ""
    total = len(entries)
    on_cnt = sum(1 for _, ok in entries if ok)
    parts = [f"{lbl}: {'ON' if ok else 'DOWN'}" for lbl, ok in entries]
    return total, on_cnt, ", ".join(parts)[:255]


def parse_cisco_envmon_psu(descrs: dict, states: dict) -> tuple:
    """CISCO-ENVMON-MIB ciscoEnvMonSupplyStatusTable: 1=normal(ON), 5=notPresent(skip), 2/3/4/6=fault."""
    entries = []
    for idx in _sorted_idx(states):
        st = _int_val(states.get(idx), 0)
        if st <= 0 or st == 5:
            continue
        label = decode_text(descrs.get(idx), 48) or f"PSU-{idx}"
        entries.append((label, st == 1))
    return _format_psu_result(entries)


def parse_cisco_fru_psu(oper_states: dict, ent_descrs: dict = None) -> tuple:
    """CISCO-ENTITY-FRU-CONTROL-MIB cefcFRUPowerStatusTable: 2=on(ON), others=fault."""
    ent_descrs = ent_descrs or {}
    entries = []
    for idx in _sorted_idx(oper_states):
        st = _int_val(oper_states.get(idx), 0)
        if st <= 0:
            continue
        label = decode_text(ent_descrs.get(idx), 48) or f"PSU-{idx}"
        entries.append((label, st == 2))
    return _format_psu_result(entries)


def parse_huawei_psu(dev_states: dict, ent_classes: dict = None, ent_oper: dict = None, ent_descrs: dict = None) -> tuple:
    """Huawei PSU status from HUAWEI-DEVICE-MIB (1=normal, 3=absent, 2=fault) or HUAWEI-ENTITY-EXTENT-MIB."""
    entries = []
    if dev_states:
        for idx in _sorted_idx(dev_states):
            st = _int_val(dev_states.get(idx), 0)
            if st <= 0 or st == 3:
                continue
            entries.append((f"PSU-{idx}", st == 1))
        if entries:
            return _format_psu_result(entries)

    ent_classes = ent_classes or {}
    ent_oper = ent_oper or {}
    ent_descrs = ent_descrs or {}
    for idx in _sorted_idx(ent_oper):
        if _int_val(ent_classes.get(idx), 0) != 6:
            continue
        st = _int_val(ent_oper.get(idx), 0)
        if st <= 1:
            continue
        label = decode_text(ent_descrs.get(idx), 48) or f"PSU-{idx}"
        entries.append((label, st in (3, 15)))
    return _format_psu_result(entries)


def parse_juniper_psu(descrs: dict, states: dict) -> tuple:
    """JUNIPER-MIB jnxOperatingTable: power supplies/PEM/PSM/PSU (2/5/6=ON, 3/4/7/8=fault, 1=skip)."""
    entries = []
    for idx in _sorted_idx(states):
        descr = decode_text(descrs.get(idx), 64)
        is_psu = idx.startswith("2.") or bool(re.search(r"\b(pem|psm|psu)\b|power\s+supply", descr, re.I))
        if not is_psu:
            continue
        st = _int_val(states.get(idx), 0)
        if st <= 1:
            continue
        entries.append((descr or f"PEM-{idx}", st in (2, 5, 6)))
    return _format_psu_result(entries)


def parse_mikrotik_psu(psu1, psu2, gauge_names: dict = None, gauge_vals: dict = None) -> tuple:
    """MIKROTIK-MIB scalar PSU1/PSU2 (1=ON, 0=fault) or RouterOS v7 health gauge table."""
    entries = []
    for label, val in (("PSU-1", psu1), ("PSU-2", psu2)):
        if is_valid_val(val):
            v = _int_val(val, -1)
            if v in (0, 1):
                entries.append((label, v == 1))
    if entries:
        return _format_psu_result(entries)

    gauge_names = gauge_names or {}
    gauge_vals = gauge_vals or {}
    for idx in _sorted_idx(gauge_names):
        name = decode_text(gauge_names.get(idx), 48)
        if not re.search(r"\bpsu\d*\b|power[\s_-]*(?:supply|state)", name, re.I):
            continue
        if idx not in gauge_vals or not is_valid_val(gauge_vals.get(idx)):
            continue
        v = _int_val(gauge_vals.get(idx), -1)
        if v in (0, 1):
            entries.append((name, v == 1))
    return _format_psu_result(entries)


def parse_fortinet_psu(sensor_names: dict, sensor_alarms: dict) -> tuple:
    """FORTINET-FORTIGATE-MIB fgHwSensorTable: entries matching ps/psu/power (0=ON, 1=fault)."""
    entries = []
    for idx in _sorted_idx(sensor_names):
        name = decode_text(sensor_names.get(idx), 48)
        if not re.search(r"\bpsu?\d*\b|power", name, re.I):
            continue
        if idx not in sensor_alarms or not is_valid_val(sensor_alarms.get(idx)):
            continue
        alarm = _int_val(sensor_alarms.get(idx), -1)
        if alarm >= 0:
            entries.append((name, alarm == 0))
    return _format_psu_result(entries)


def parse_hpe_psu(ent_classes: dict, err_states: dict, ent_descrs: dict = None) -> tuple:
    """HPE Comware HH3C-ENTITY-EXT-MIB hh3cEntityExtErrorStatus joined with entPhysicalClass == 6."""
    ent_descrs = ent_descrs or {}
    entries = []
    for idx in _sorted_idx(err_states):
        if _int_val(ent_classes.get(idx), 0) != 6:
            continue
        st = _int_val(err_states.get(idx), 0)
        if st <= 0 or st == 81:
            continue
        label = decode_text(ent_descrs.get(idx), 48) or f"PSU-{idx}"
        entries.append((label, st == 2))
    return _format_psu_result(entries)


def parse_entity_state_psu(ent_classes: dict, oper_states: dict, ent_descrs: dict = None) -> tuple:
    """RFC 4268 ENTITY-STATE-MIB entStateOper joined with entPhysicalClass == 6 (3=enabled, 2=disabled, 1=unknown)."""
    ent_descrs = ent_descrs or {}
    entries = []
    for idx in _sorted_idx(oper_states):
        if _int_val(ent_classes.get(idx), 0) != 6:
            continue
        st = _int_val(oper_states.get(idx), 0)
        if st <= 1:
            continue
        label = decode_text(ent_descrs.get(idx), 48) or f"PSU-{idx}"
        entries.append((label, st == 3))
    return _format_psu_result(entries)


def parse_cpu_percent(values, mode: str = "max"):
    """Extract CPU % (0..100) from a scalar or dict of SNMP integers. Returns None if no valid samples."""
    if values is None:
        return None
    raw_list = list(values.values()) if isinstance(values, dict) else [values]
    nums = []
    for v in raw_list:
        if not is_valid_val(v):
            continue
        try:
            n = int(v)
        except (TypeError, ValueError):
            continue
        if 0 <= n <= 100:
            nums.append(n)
    if not nums:
        return None
    if mode == "avg":
        return round(sum(nums) / len(nums))
    return max(nums)


_TRANSCEIVER_TEMP_RE = re.compile(
    r"\b(?:sfp|qsfp|xfp|xcvr|transceiver|dom|optical|optic)\b|subslot.*transceiver", re.I
)
# Internal forwarding ASIC / silicon die sensors normally run 75-90 C (thresholds ~95-115 C).
_SILICON_DIE_TEMP_RE = re.compile(
    r"\b(?:cylon|doppler|uadp|qfp|cpp|esp|npu|fpga|serdes|tcam|nile)\d*\b|\b(?:silicon|die|junction)\b",
    re.I,
)
_PRIMARY_TEMP_RE = re.compile(
    r"\b(?:inlet|intake|outlet|exhaust|ambient|chassis|system|board|cpu|mpu|lpu|rp|re|routing\s*engine|fpc|hotspot|switch)\b",
    re.I,
)
_SILICON_DIE_ALERT_C = 100
_SENSOR_SCALE_FACTORS = {
    1: 1e-24,   # yocto
    2: 1e-21,   # zepto
    3: 1e-18,   # atto
    4: 1e-15,   # femto
    5: 1e-12,   # pico
    6: 1e-9,    # nano
    7: 1e-6,    # micro
    8: 1e-3,    # milli
    9: 1.0,     # units
    10: 1e3,    # kilo
    11: 1e6,    # mega
    12: 1e9,    # giga
    13: 1e12,   # tera
    14: 1e15,   # exa
    15: 1e18,   # peta
    16: 1e21,   # zetta
    17: 1e24,   # yotta
}


@dataclass(frozen=True)
class _TempSensor:
    label: str
    temp_c: int
    device_state: str = None       # "normal" | "warning" | "critical" | None
    high_threshold_c: int = None


def _sensor_alarmed(sensor: _TempSensor, default_threshold: int) -> bool:
    if sensor.device_state in ("warning", "critical"):
        return True
    if sensor.device_state == "normal":
        return False
    if _TRANSCEIVER_TEMP_RE.search(sensor.label):
        return False
    if _SILICON_DIE_TEMP_RE.search(sensor.label):
        return sensor.temp_c >= _SILICON_DIE_ALERT_C
    return sensor.temp_c >= default_threshold


def _sensor_auxiliary(sensor: _TempSensor, default_threshold: int) -> bool:
    if _sensor_alarmed(sensor, default_threshold):
        return False
    if _TRANSCEIVER_TEMP_RE.search(sensor.label) or _SILICON_DIE_TEMP_RE.search(sensor.label):
        return True
    return (
        sensor.device_state == "normal"
        and sensor.high_threshold_c is not None
        and sensor.high_threshold_c >= 95
        and sensor.temp_c >= 65
    )


def _evaluate_temp_sensors(entries, default_threshold: int = DEFAULT_TEMP_THRESHOLD) -> tuple:
    """entries: list of (label, temp_c) or _TempSensor -> (peak_c | None, detail_str, temp_alert | None)."""
    valid = []
    for item in entries:
        sensor = item if isinstance(item, _TempSensor) else _TempSensor(item[0], int(item[1]))
        t = int(sensor.temp_c)
        if -10 <= t <= 125:
            valid.append(
                _TempSensor(sensor.label, t, sensor.device_state, sensor.high_threshold_c)
                if t != sensor.temp_c
                else sensor
            )
    if not valid:
        return None, "", None

    alarmed = [s for s in valid if _sensor_alarmed(s, default_threshold)]
    chassis = [s for s in valid if not _sensor_auxiliary(s, default_threshold)]
    chosen = chassis if chassis else valid
    peak = max(s.temp_c for s in (alarmed if alarmed else chosen))

    dedup = {}
    for s in chosen:
        key = s.label.strip().lower()
        prio = (0 if _sensor_alarmed(s, default_threshold) else 1, -s.temp_c)
        if key not in dedup or prio < dedup[key][0]:
            dedup[key] = (prio, s)

    hottest = sorted(
        (pair[1] for pair in dedup.values()),
        key=lambda s: (
            0 if _sensor_alarmed(s, default_threshold) else 1,
            -s.temp_c,
            0 if _PRIMARY_TEMP_RE.search(s.label) else 1,
        ),
    )[:4]
    parts = [f"{s.label}: {s.temp_c}°C" for s in hottest]

    if alarmed:
        temp_alert = True
    elif not chassis and all(s.device_state is None for s in valid):
        if all(_SILICON_DIE_TEMP_RE.search(s.label) for s in valid):
            temp_alert = peak >= _SILICON_DIE_ALERT_C
        else:
            temp_alert = peak >= default_threshold
    else:
        temp_alert = False

    return peak, ", ".join(parts)[:255], temp_alert


def _format_temp_result(entries, include_alert: bool = False) -> tuple:
    """entries: list of (label, temp_c_int) or _TempSensor -> (peak, detail[, temp_alert])."""
    peak, detail, temp_alert = _evaluate_temp_sensors(entries)
    return (peak, detail, temp_alert) if include_alert else (peak, detail)


def parse_cisco_envmon_temp(
    descrs: dict, values: dict, states: dict = None, thresholds: dict = None, include_alert: bool = False
) -> tuple:
    """CISCO-ENVMON-MIB ciscoEnvMonTemperatureStatusTable: state 5=notPresent, 6=notFunctioning."""
    states = states or {}
    thresholds = thresholds or {}
    entries = []
    for idx in _sorted_idx(values):
        raw = values.get(idx)
        if not is_valid_val(raw):
            continue
        has_state = bool(states and idx in states and is_valid_val(states.get(idx)))
        st = _int_val(states.get(idx), 1) if has_state else 1
        if st in (5, 6):
            continue
        t = _int_val(raw, -999)
        if t <= 0 or t > 125:
            continue
        dev_state = None
        if has_state:
            if st == 1:
                dev_state = "normal"
            elif st == 2:
                dev_state = "warning"
            elif st in (3, 4):
                dev_state = "critical"
        th_c = _int_val(thresholds.get(idx), -999) if thresholds and idx in thresholds else -999
        high_th = th_c if 30 <= th_c <= 145 else None
        label = decode_text(descrs.get(idx), 40) or f"Temp-{idx}"
        entries.append(_TempSensor(label, t, dev_state, high_th))
    return _format_temp_result(entries, include_alert=include_alert)


def _group_threshold_keys(thresh_sevs: dict, thresh_vals: dict, thresh_evals: dict, thresh_rels: dict) -> dict:
    by_ent = {}
    for mapping in (thresh_sevs, thresh_vals, thresh_evals, thresh_rels):
        if not mapping:
            continue
        for key in mapping:
            ent_idx = str(key).split(".", 1)[0]
            by_ent.setdefault(ent_idx, set()).add(str(key))
    return by_ent


def parse_entity_sensor_temp(
    types: dict,
    scales: dict,
    precs: dict,
    values: dict,
    statuses: dict = None,
    ent_descrs: dict = None,
    thresh_sevs: dict = None,
    thresh_rels: dict = None,
    thresh_vals: dict = None,
    thresh_evals: dict = None,
    include_alert: bool = False,
) -> tuple:
    """RFC 3433 ENTITY-SENSOR-MIB / CISCO-ENTITY-SENSOR-MIB (type 8 = celsius, status 1 = ok)."""
    ent_descrs = ent_descrs or {}
    statuses = statuses or {}
    scales = scales or {}
    precs = precs or {}
    thresh_sevs = thresh_sevs or {}
    thresh_rels = thresh_rels or {}
    thresh_vals = thresh_vals or {}
    thresh_evals = thresh_evals or {}
    thresh_keys_by_ent = _group_threshold_keys(thresh_sevs, thresh_vals, thresh_evals, thresh_rels)

    entries = []
    for idx in _sorted_idx(types):
        if _int_val(types.get(idx), 0) != 8:
            continue
        if statuses and idx in statuses and _int_val(statuses.get(idx), 1) != 1:
            continue
        raw = values.get(idx)
        if not is_valid_val(raw):
            continue
        try:
            num = float(raw)
        except (TypeError, ValueError):
            continue
        scale = _SENSOR_SCALE_FACTORS.get(_int_val(scales.get(idx), 9), 1.0)
        prec = max(-6, min(6, _int_val(precs.get(idx), 0)))
        temp_c = round(num * scale * (10.0 ** (-prec)))
        if temp_c <= 0 or temp_c > 125:
            continue

        high_th = None
        worst_sev = 0
        has_eval = False
        for k in sorted(thresh_keys_by_ent.get(str(idx), ())):
            sev = _int_val(thresh_sevs.get(k), 0) if thresh_sevs else 10
            if sev < 10:
                continue
            rel = _int_val(thresh_rels.get(k), 0) if thresh_rels else 0
            if rel in (1, 2):
                continue
            th_c = None
            raw_th = thresh_vals.get(k)
            if is_valid_val(raw_th):
                try:
                    th_c = round(float(raw_th) * scale * (10.0 ** (-prec)))
                except (TypeError, ValueError):
                    th_c = None
                if th_c is not None and not (30 <= th_c <= 145):
                    continue
            if rel == 0 and (th_c is None or th_c < 35):
                continue
            has_eval = True
            if th_c is not None:
                high_th = th_c if high_th is None else min(high_th, th_c)
            if thresh_evals and k in thresh_evals:
                breached = _int_val(thresh_evals.get(k), 0) == 1
            elif th_c is not None:
                breached = temp_c > th_c if rel == 3 else temp_c >= th_c
            else:
                breached = False
            if breached and sev > worst_sev:
                worst_sev = sev

        if worst_sev >= 20:
            dev_state = "critical"
        elif worst_sev >= 10:
            dev_state = "warning"
        elif has_eval:
            dev_state = "normal"
        else:
            dev_state = None

        label = decode_text(ent_descrs.get(idx), 40) or f"Sensor-{idx}"
        entries.append(_TempSensor(label, temp_c, dev_state, high_th))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_huawei_temp(
    temps: dict, ent_descrs: dict = None, thresholds: dict = None, include_alert: bool = False
) -> tuple:
    """Huawei HUAWEI-ENTITY-EXTENT-MIB hwEntityTemperature (skip 0 / 255 / >= 125 sentinels)."""
    ent_descrs = ent_descrs or {}
    thresholds = thresholds or {}
    entries = []
    for idx in _sorted_idx(temps):
        t = _int_val(temps.get(idx), -999)
        if t <= 0 or t >= 125:
            continue
        th_c = _int_val(thresholds.get(idx), -999) if thresholds and idx in thresholds else -999
        high_th = th_c if 30 <= th_c <= 145 else None
        dev_state = ("critical" if t >= high_th else "normal") if high_th is not None else None
        label = decode_text(ent_descrs.get(idx), 40) or f"Board-{idx}"
        entries.append(_TempSensor(label, t, dev_state, high_th))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_juniper_temp(descrs: dict, temps: dict, include_alert: bool = False) -> tuple:
    """JUNIPER-MIB jnxOperatingTemp (°C)."""
    entries = []
    for idx in _sorted_idx(temps):
        t = _int_val(temps.get(idx), -999)
        if t <= 0 or t > 125:
            continue
        label = decode_text(descrs.get(idx), 40) or f"Sensor-{idx}"
        entries.append((label, t))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_mikrotik_temp(
    board_temp,
    cpu_temp,
    gauge_names: dict = None,
    gauge_vals: dict = None,
    gauge_types: dict = None,
    include_alert: bool = False,
) -> tuple:
    """MIKROTIK-MIB scalar board/CPU temperatures (tenths of °C) or RouterOS v7 health gauge table."""
    entries = []
    for label, raw in (("Board", board_temp), ("CPU", cpu_temp)):
        if is_valid_val(raw):
            v = _int_val(raw, -999)
            if v > 0:
                t = round(v / 10) if v > 125 else v
                if 0 < t <= 125:
                    entries.append((label, t))

    gauge_names = gauge_names or {}
    gauge_vals = gauge_vals or {}
    gauge_types = gauge_types or {}
    for idx in _sorted_idx(gauge_names):
        name = decode_text(gauge_names.get(idx), 40)
        g_type = _int_val(gauge_types.get(idx), 0) if idx in gauge_types else 0
        is_temp = g_type == 1 or bool(re.search(r"temp", name, re.I))
        if not is_temp or idx not in gauge_vals or not is_valid_val(gauge_vals.get(idx)):
            continue
        v = _int_val(gauge_vals.get(idx), -999)
        if v <= 0:
            continue
        t = round(v / 10) if v > 125 else v
        if 0 < t <= 125:
            entries.append((name or f"Temp-{idx}", t))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_fortinet_temp(
    sensor_names: dict, sensor_vals: dict, sensor_alarms: dict = None, include_alert: bool = False
) -> tuple:
    """FORTINET-FORTIGATE-MIB fgHwSensorTable temperature entries."""
    sensor_alarms = sensor_alarms or {}
    entries = []
    for idx in _sorted_idx(sensor_names):
        name = decode_text(sensor_names.get(idx), 40)
        if not re.search(r"temp|thermal|\bdts\b", name, re.I):
            continue
        if idx not in sensor_vals or not is_valid_val(sensor_vals.get(idx)):
            continue
        txt = decode_text(sensor_vals.get(idx), 32)
        m = re.search(r"(-?\d+(?:\.\d+)?)", txt)
        if not m:
            continue
        t = round(float(m.group(1)))
        if 0 < t <= 125:
            dev_state = None
            if sensor_alarms and idx in sensor_alarms and is_valid_val(sensor_alarms.get(idx)):
                alarm = _int_val(sensor_alarms.get(idx), -1)
                if alarm == 1:
                    dev_state = "critical"
                elif alarm == 0:
                    dev_state = "normal"
            entries.append(_TempSensor(name or f"Temp-{idx}", t, dev_state))
    return _format_temp_result(entries, include_alert=include_alert)


def parse_hpe_temp(temps: dict, ent_descrs: dict = None, include_alert: bool = False) -> tuple:
    """HPE Comware HH3C-ENTITY-EXT-MIB hh3cEntityExtTemperature (skip 65535 / <= 0)."""
    ent_descrs = ent_descrs or {}
    entries = []
    for idx in _sorted_idx(temps):
        t = _int_val(temps.get(idx), -999)
        if t <= 0 or t > 125:
            continue
        label = decode_text(ent_descrs.get(idx), 40) or f"Module-{idx}"
        entries.append((label, t))
    return _format_temp_result(entries, include_alert=include_alert)
