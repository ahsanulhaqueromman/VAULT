"""SNMPv2c domain rules: profile/device validation, reboot detection and uptime formatting. Pure Python."""
from domain.shared.errors import ValidationError

PROFILE_NAME_MAX = 80
COMMUNITY_MAX = 128
NOTES_MAX = 250
MIN_PORT, MAX_PORT = 1, 65535
MIN_TIMEOUT_S, MAX_TIMEOUT_S = 1, 15
MIN_RETRIES, MAX_RETRIES = 0, 3

DEFAULT_CPU_THRESHOLD = 80
MIN_CPU_THRESHOLD = 50
MAX_CPU_THRESHOLD = 99
DEFAULT_TEMP_THRESHOLD = 70
TEMP_WARN_THRESHOLD = 55

# 32-bit TimeTicks wraparound: 2^32 centiseconds (~497.10 days).
TIMETICKS_WRAP = 1 << 32
MIN_UPTIME_FOR_REBOOT_CS = 30000        # 5 minutes; ignore noisy freshly booted checks
WRAP_HIGH_THRESHOLD_CS = TIMETICKS_WRAP - 8640000   # within ~24h of wraparound


def _text(value, max_len, field, label, required=False):
    raw = str("" if value is None else value).strip()
    if not raw:
        if required:
            raise ValidationError(f"{label} is required", field=field)
        return ""
    if len(raw) > max_len:
        raise ValidationError(f"{label} must be {max_len} characters or fewer", field=field)
    return raw


def _int(value, default, minimum, maximum, field, label, allow_none=False):
    if value is None or value == "":
        return None if allow_none else default
    if isinstance(value, bool):
        raise ValidationError(f"{label} must be a whole number", field=field)
    try:
        num = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"{label} must be a whole number", field=field)
    if num < minimum or num > maximum:
        raise ValidationError(f"{label} must be between {minimum} and {maximum}", field=field)
    return num


def _bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def validate_profile(data, is_create=True):
    """Validate an SNMPv2c profile payload -> normalized dict. Empty community on edit keeps existing."""
    data = data or {}
    name = _text(data.get("name"), PROFILE_NAME_MAX, "name", "Profile name", required=True)
    raw_comm = data.get("community")
    if raw_comm is not None and not isinstance(raw_comm, str):
        raise ValidationError("Community string must be text", field="community")
    comm = (raw_comm or "").strip()
    if is_create and not comm:
        raise ValidationError("Community string is required", field="community")
    if len(comm) > COMMUNITY_MAX:
        raise ValidationError(f"Community string must be {COMMUNITY_MAX} characters or fewer", field="community")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in comm):
        raise ValidationError("Community string contains control characters", field="community")

    port = _int(data.get("port"), 161, MIN_PORT, MAX_PORT, "port", "SNMP port")
    timeout_s = _int(data.get("timeout_s"), 3, MIN_TIMEOUT_S, MAX_TIMEOUT_S, "timeout_s", "Timeout (seconds)")
    retries = _int(data.get("retries"), 1, MIN_RETRIES, MAX_RETRIES, "retries", "Retries")
    is_default = _bool(data.get("is_default"), False)
    notes = _text(data.get("notes"), NOTES_MAX, "notes", "Notes", required=False)
    return {
        "name": name,
        "community": comm or None,
        "port": port,
        "timeout_s": timeout_s,
        "retries": retries,
        "is_default": is_default,
        "notes": notes,
    }


def validate_device_snmp(data):
    """Validate per-device SNMP settings payload -> normalized dict."""
    data = data or {}
    enabled = _bool(data.get("enabled"), True)
    raw_pid = data.get("profile_id")
    profile_id = None
    if raw_pid not in (None, "", 0, "0"):
        profile_id = _int(raw_pid, None, 1, (1 << 63) - 1, "profile_id", "SNMP profile")

    raw_comm = data.get("community_override")
    if raw_comm is not None and not isinstance(raw_comm, str):
        raise ValidationError("Community override must be text", field="community_override")
    comm_override = (raw_comm or "").strip()
    if len(comm_override) > COMMUNITY_MAX:
        raise ValidationError(f"Community override must be {COMMUNITY_MAX} characters or fewer", field="community_override")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in comm_override):
        raise ValidationError("Community override contains control characters", field="community_override")

    clear_override = _bool(data.get("clear_override"), False)
    port_override = _int(
        data.get("port_override"), None, MIN_PORT, MAX_PORT, "port_override", "SNMP port override", allow_none=True
    )
    return {
        "enabled": enabled,
        "profile_id": profile_id,
        "community_override": comm_override or None,
        "clear_override": clear_override,
        "port_override": port_override,
    }


def detect_reboot(prev_uptime_cs, new_uptime_cs, elapsed_seconds=None) -> bool:
    """True when sysUpTime dropped due to a device reboot, ignoring 32-bit TimeTicks wraparound (~497 days)."""
    if prev_uptime_cs is None or new_uptime_cs is None:
        return False
    if prev_uptime_cs < MIN_UPTIME_FOR_REBOOT_CS or new_uptime_cs < 0:
        return False
    if new_uptime_cs >= prev_uptime_cs:
        return False
    # Guard against 32-bit TimeTicks rollover after ~497.1 days of continuous uptime.
    if prev_uptime_cs >= WRAP_HIGH_THRESHOLD_CS and new_uptime_cs < 8640000:
        return False
    if elapsed_seconds is not None and elapsed_seconds > 0:
        expected_wrapped = (prev_uptime_cs + int(elapsed_seconds * 100))
        if expected_wrapped >= TIMETICKS_WRAP and abs((expected_wrapped - TIMETICKS_WRAP) - new_uptime_cs) < 60000:
            return False
    return True


def format_uptime(cs) -> str:
    """Format SNMP sysUpTime (centiseconds) into a concise human string."""
    if cs is None or cs < 0:
        return ""
    total_s = int(cs) // 100
    if total_s < 60:
        return "< 1m"
    days, rem = divmod(total_s, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def reboot_notice(open_count: int, sample_rows: list):
    """Build top-bar Notification Bell item for unexpected SNMP reboots, or None."""
    if not open_count:
        return None
    names = [r.get("name") or r.get("ip") or f"Device #{r.get('device_id')}" for r in sample_rows[:2]]
    extra = f" + {open_count - len(names)} more" if open_count > len(names) else ""
    title = (
        f"1 unexpected reboot detected (SNMP)"
        if open_count == 1
        else f"{open_count} unexpected reboots detected (SNMP)"
    )
    return {
        "key": "snmp-reboot",
        "severity": "warning",
        "icon": "reboot",
        "count": open_count,
        "page": "dashboard",
        "title": title,
        "detail": ", ".join(names) + extra if names else "Check Needs attention on Dashboard",
    }


def evaluate_health(psu_total: int, psu_on: int, cpu_percent, cpu_threshold: int = DEFAULT_CPU_THRESHOLD) -> tuple:
    """Return (psu_alert_open, cpu_alert_open) from PSU and CPU telemetry."""
    psu_alert = bool(psu_total and psu_total > 0 and psu_on < psu_total)
    cpu_alert = bool(cpu_percent is not None and cpu_percent >= cpu_threshold)
    return psu_alert, cpu_alert


def evaluate_temp_alert(temperature_c, temp_threshold: int = DEFAULT_TEMP_THRESHOLD, sensor_alert=None) -> bool:
    """True when a temperature sensor breached its device threshold or chassis peak >= temp_threshold (°C)."""
    if sensor_alert is not None:
        return bool(sensor_alert)
    return bool(temperature_c is not None and temperature_c >= temp_threshold)


def health_notice(open_count: int, sample_rows: list):
    """Top-bar Notification Bell item for SNMP PSU / CPU / temperature problems, or None."""
    if not open_count:
        return None
    has_critical = any(r.get("psu_alert_open") or r.get("temp_alert_open") for r in sample_rows)
    names = []
    for r in sample_rows[:2]:
        label = r.get("name") or r.get("ip") or f"Device #{r.get('device_id')}"
        tags = []
        if r.get("psu_alert_open"):
            tags.append(f"PSU {r.get('psu_on', 0)}/{r.get('psu_total', 0)} ON")
        if r.get("cpu_alert_open") and r.get("cpu_percent") is not None:
            tags.append(f"CPU {r['cpu_percent']}%")
        if r.get("temp_alert_open") and r.get("temperature_c") is not None:
            tags.append(f"Temp {r['temperature_c']}°C")
        names.append(f"{label} ({', '.join(tags)})" if tags else label)
    extra = f" + {open_count - len(names)} more" if open_count > len(names) else ""
    title = (
        "1 device has a hardware health alert (SNMP)"
        if open_count == 1
        else f"{open_count} devices have hardware health alerts (SNMP)"
    )
    return {
        "key": "snmp-health",
        "severity": "critical" if has_critical else "warning",
        "icon": "hardware",
        "count": open_count,
        "page": "dashboard",
        "title": title,
        "detail": "; ".join(names) + extra if names else "Check Needs attention on Dashboard",
    }


def usable_serial(value):
    """Ignore empty and placeholder ENTITY-MIB responses, including all-zero serials."""
    value = (value or "").strip()[:120]
    if value.lower() in ("unknown", "none", "not available", "n/a", "na", "null", "not specified"):
        return ""
    return value if value.strip("0- .") else ""


def replaced(previous, current):
    old, new = usable_serial(previous), usable_serial(current)
    return bool(old and new and old.casefold() != new.casefold())
