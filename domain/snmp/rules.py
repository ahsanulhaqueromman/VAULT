"""SNMPv2c & SNMPv3 domain rules: profile/device validation, reboot detection and uptime formatting. Pure Python."""
from domain.shared.errors import ValidationError

PROFILE_NAME_MAX = 80
COMMUNITY_MAX = 128
USERNAME_MAX = 128
CONTEXT_MAX = 128
USM_SECRET_MIN = 8
USM_SECRET_MAX = 128
NOTES_MAX = 250
MIN_PORT, MAX_PORT = 1, 65535
MIN_TIMEOUT_S, MAX_TIMEOUT_S = 1, 15
MIN_RETRIES, MAX_RETRIES = 0, 3

SNMP_VERSION_V2C = "v2c"
SNMP_VERSION_V3 = "v3"
SNMP_VERSIONS = (SNMP_VERSION_V2C, SNMP_VERSION_V3)

SEC_NOAUTH_NOPRIV = "noAuthNoPriv"
SEC_AUTH_NOPRIV = "authNoPriv"
SEC_AUTH_PRIV = "authPriv"
SEC_LEVELS = (SEC_NOAUTH_NOPRIV, SEC_AUTH_NOPRIV, SEC_AUTH_PRIV)

AUTH_PROTOCOLS = ("SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "MD5")
PRIV_PROTOCOLS = ("AES", "AES-192", "AES-256", "DES")

_VERSION_ALIASES = {
    "2": SNMP_VERSION_V2C,
    "2c": SNMP_VERSION_V2C,
    "v2": SNMP_VERSION_V2C,
    "v2c": SNMP_VERSION_V2C,
    "snmpv2": SNMP_VERSION_V2C,
    "snmpv2c": SNMP_VERSION_V2C,
    "3": SNMP_VERSION_V3,
    "v3": SNMP_VERSION_V3,
    "snmpv3": SNMP_VERSION_V3,
}
_SEC_LEVEL_ALIASES = {
    "noauthnopriv": SEC_NOAUTH_NOPRIV,
    "authnopriv": SEC_AUTH_NOPRIV,
    "authpriv": SEC_AUTH_PRIV,
}
_AUTH_PROTO_ALIASES = {
    "sha": "SHA",
    "sha1": "SHA",
    "sha-1": "SHA",
    "sha224": "SHA-224",
    "sha-224": "SHA-224",
    "sha256": "SHA-256",
    "sha-256": "SHA-256",
    "sha384": "SHA-384",
    "sha-384": "SHA-384",
    "sha512": "SHA-512",
    "sha-512": "SHA-512",
    "md5": "MD5",
}
_PRIV_PROTO_ALIASES = {
    "aes": "AES",
    "aes128": "AES",
    "aes-128": "AES",
    "aes192": "AES-192",
    "aes-192": "AES-192",
    "aes256": "AES-256",
    "aes-256": "AES-256",
    "des": "DES",
}

DEFAULT_CPU_THRESHOLD = 80
MIN_CPU_THRESHOLD = 50
MAX_CPU_THRESHOLD = 99
DEFAULT_TEMP_THRESHOLD = 70
TEMP_WARN_THRESHOLD = 55

# 32-bit TimeTicks wraparound: 2^32 centiseconds (~497.10 days).
TIMETICKS_WRAP = 1 << 32
MIN_UPTIME_FOR_REBOOT_CS = 30000        # 5 minutes; ignore noisy freshly booted checks
WRAP_HIGH_THRESHOLD_CS = TIMETICKS_WRAP - 8640000   # within ~24h of wraparound


def _text(value, max_len, field, label, required=False, no_control=False):
    raw = str("" if value is None else value).strip()
    if not raw:
        if required:
            raise ValidationError(f"{label} is required", field=field)
        return ""
    if len(raw) > max_len:
        raise ValidationError(f"{label} must be {max_len} characters or fewer", field=field)
    if no_control and any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValidationError(f"{label} contains control characters", field=field)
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


def _clean_version(raw, default=SNMP_VERSION_V2C, field="version"):
    if raw is None or str(raw).strip() == "":
        return default
    norm = _VERSION_ALIASES.get(str(raw).strip().lower())
    if not norm:
        raise ValidationError("SNMP version must be SNMPv2c or SNMPv3", field=field)
    return norm


def _clean_sec_level(raw, default=SEC_AUTH_PRIV, field="sec_level"):
    if raw is None or str(raw).strip() == "":
        return default
    norm = _SEC_LEVEL_ALIASES.get(str(raw).strip().lower())
    if not norm:
        raise ValidationError("Security level must be authPriv, authNoPriv, or noAuthNoPriv", field=field)
    return norm


def _clean_auth_proto(raw, default="SHA-256", field="auth_protocol"):
    if raw is None or str(raw).strip() == "":
        return default
    norm = _AUTH_PROTO_ALIASES.get(str(raw).strip().lower())
    if not norm:
        raise ValidationError(f"Auth protocol must be one of: {', '.join(AUTH_PROTOCOLS)}", field=field)
    return norm


def _clean_priv_proto(raw, default="AES", field="priv_protocol"):
    if raw is None or str(raw).strip() == "":
        return default
    norm = _PRIV_PROTO_ALIASES.get(str(raw).strip().lower())
    if not norm:
        raise ValidationError("Privacy protocol must be AES-128, AES-192, AES-256, or DES", field=field)
    return norm


def _clean_usm_secret(raw, field, label, required=False):
    if raw is not None and not isinstance(raw, str):
        raise ValidationError(f"{label} must be text", field=field)
    secret = raw or ""
    if not secret:
        if required:
            raise ValidationError(f"{label} is required", field=field)
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in secret):
        raise ValidationError(f"{label} contains control characters", field=field)
    if len(secret) < USM_SECRET_MIN:
        raise ValidationError(f"{label} must be at least {USM_SECRET_MIN} characters (RFC 3414)", field=field)
    if len(secret) > USM_SECRET_MAX:
        raise ValidationError(f"{label} must be {USM_SECRET_MAX} characters or fewer", field=field)
    return secret


def _clean_community(raw, field, label, required=False):
    if raw is not None and not isinstance(raw, str):
        raise ValidationError(f"{label} must be text", field=field)
    comm = (raw or "").strip()
    if not comm:
        if required:
            raise ValidationError(f"{label} is required", field=field)
        return None
    if len(comm) > COMMUNITY_MAX:
        raise ValidationError(f"{label} must be {COMMUNITY_MAX} characters or fewer", field=field)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in comm):
        raise ValidationError(f"{label} contains control characters", field=field)
    return comm


def validate_profile(data, is_create=True, existing=None):
    """Validate an SNMPv2c/SNMPv3 profile payload -> normalized dict. Empty secrets on edit keep existing."""
    data = data or {}
    name = _text(data.get("name"), PROFILE_NAME_MAX, "name", "Profile name", required=True)
    default_ver = existing.version if (not is_create and existing is not None) else SNMP_VERSION_V2C
    version = _clean_version(data.get("version"), default=default_ver, field="version")

    comm = None
    sec_level = existing.sec_level if existing else SEC_AUTH_PRIV
    username = existing.username if existing else ""
    auth_proto = existing.auth_protocol if existing else "SHA-256"
    auth_pw = None
    priv_proto = existing.priv_protocol if existing else "AES"
    priv_pw = None
    context_name = existing.context_name if existing else ""

    if version == SNMP_VERSION_V2C:
        need_comm = is_create or (existing is not None and not existing.community)
        comm = _clean_community(data.get("community"), "community", "Community string", required=need_comm)
        if "context_name" in data:
            context_name = _text(data.get("context_name"), CONTEXT_MAX, "context_name", "Context name", no_control=True)
    else:
        if data.get("community"):
            comm = _clean_community(data.get("community"), "community", "Community string", required=False)
        sec_level = _clean_sec_level(data.get("sec_level"), default=sec_level, field="sec_level")
        raw_user = data.get("username", username if not is_create else "")
        username = _text(raw_user, USERNAME_MAX, "username", "USM username", required=True, no_control=True)
        raw_ctx = data.get("context_name", context_name if not is_create else "")
        context_name = _text(raw_ctx, CONTEXT_MAX, "context_name", "Context name", required=False, no_control=True)
        auth_proto = _clean_auth_proto(data.get("auth_protocol"), default=auth_proto, field="auth_protocol")
        priv_proto = _clean_priv_proto(data.get("priv_protocol"), default=priv_proto, field="priv_protocol")

        need_auth = sec_level in (SEC_AUTH_NOPRIV, SEC_AUTH_PRIV) and (
            is_create or not (existing and existing.auth_password)
        )
        auth_pw = _clean_usm_secret(data.get("auth_password"), "auth_password", "Auth password", required=need_auth)

        need_priv = sec_level == SEC_AUTH_PRIV and (
            is_create or not (existing and existing.priv_password)
        )
        priv_pw = _clean_usm_secret(data.get("priv_password"), "priv_password", "Privacy password", required=need_priv)

    def_port = existing.port if (not is_create and existing is not None) else 161
    def_timeout = existing.timeout_s if (not is_create and existing is not None) else 3
    def_retries = existing.retries if (not is_create and existing is not None) else 1
    def_default = existing.is_default if (not is_create and existing is not None) else False
    def_notes = existing.notes if (not is_create and existing is not None and "notes" not in data) else data.get("notes")

    port = _int(data.get("port"), def_port, MIN_PORT, MAX_PORT, "port", "SNMP port")
    timeout_s = _int(data.get("timeout_s"), def_timeout, MIN_TIMEOUT_S, MAX_TIMEOUT_S, "timeout_s", "Timeout (seconds)")
    retries = _int(data.get("retries"), def_retries, MIN_RETRIES, MAX_RETRIES, "retries", "Retries")
    is_default = _bool(data.get("is_default"), def_default)
    notes = _text(def_notes, NOTES_MAX, "notes", "Notes", required=False)
    return {
        "name": name,
        "version": version,
        "community": comm,
        "sec_level": sec_level,
        "username": username,
        "auth_protocol": auth_proto,
        "auth_password": auth_pw,
        "priv_protocol": priv_proto,
        "priv_password": priv_pw,
        "context_name": context_name,
        "port": port,
        "timeout_s": timeout_s,
        "retries": retries,
        "is_default": is_default,
        "notes": notes,
    }


def validate_device_snmp(data, existing=None):
    """Validate per-device SNMP settings payload -> normalized dict (supports v2c or v3 device overrides)."""
    data = data or {}
    enabled = _bool(data.get("enabled"), True)
    raw_pid = data.get("profile_id")
    profile_id = None
    if raw_pid not in (None, "", 0, "0"):
        profile_id = _int(raw_pid, None, 1, (1 << 63) - 1, "profile_id", "SNMP profile")

    clear_override = _bool(data.get("clear_override"), False)
    port_override = _int(
        data.get("port_override"), None, MIN_PORT, MAX_PORT, "port_override", "SNMP port override", allow_none=True
    )

    raw_ver_ov = str(data.get("version_override") or "").strip()
    clear_cred_override = clear_override or raw_ver_ov.lower() in ("none", "inherit")

    comm_override = _clean_community(
        data.get("community_override"), "community_override", "Community override", required=False
    )

    if clear_cred_override:
        version_override = ""
    elif raw_ver_ov:
        version_override = _clean_version(raw_ver_ov, field="version_override")
    elif comm_override:
        version_override = SNMP_VERSION_V2C
    elif existing is not None:
        version_override = existing.effective_override_version
    else:
        version_override = ""

    sec_level_ov = ""
    username_ov = ""
    auth_proto_ov = ""
    auth_pw_ov = None
    priv_proto_ov = ""
    priv_pw_ov = None
    context_ov = ""

    if version_override == SNMP_VERSION_V2C and not clear_cred_override:
        if raw_ver_ov and not comm_override and not (existing and existing.community_override):
            raise ValidationError("Community override is required", field="community_override")
    elif version_override == SNMP_VERSION_V3 and not clear_cred_override:
        comm_override = None
        def_sec = (existing.sec_level_override if existing and existing.sec_level_override else SEC_AUTH_PRIV)
        sec_level_ov = _clean_sec_level(
            data.get("sec_level_override"), default=def_sec, field="sec_level_override"
        )
        def_user = existing.username_override if existing else ""
        username_ov = _text(
            data.get("username_override", def_user),
            USERNAME_MAX,
            "username_override",
            "USM username override",
            required=True,
            no_control=True,
        )
        def_ctx = existing.context_override if existing else ""
        context_ov = _text(
            data.get("context_override", def_ctx),
            CONTEXT_MAX,
            "context_override",
            "Context override",
            required=False,
            no_control=True,
        )
        def_ap = existing.auth_protocol_override if (existing and existing.auth_protocol_override) else "SHA-256"
        auth_proto_ov = _clean_auth_proto(
            data.get("auth_protocol_override"), default=def_ap, field="auth_protocol_override"
        )
        def_pp = existing.priv_protocol_override if (existing and existing.priv_protocol_override) else "AES"
        priv_proto_ov = _clean_priv_proto(
            data.get("priv_protocol_override"), default=def_pp, field="priv_protocol_override"
        )
        need_auth = sec_level_ov in (SEC_AUTH_NOPRIV, SEC_AUTH_PRIV) and not (
            existing and existing.auth_password_override
        )
        auth_pw_ov = _clean_usm_secret(
            data.get("auth_password_override"), "auth_password_override", "Auth password override", required=need_auth
        )
        need_priv = sec_level_ov == SEC_AUTH_PRIV and not (
            existing and existing.priv_password_override
        )
        priv_pw_ov = _clean_usm_secret(
            data.get("priv_password_override"),
            "priv_password_override",
            "Privacy password override",
            required=need_priv,
        )

    return {
        "enabled": enabled,
        "profile_id": profile_id,
        "clear_override": clear_override,
        "clear_cred_override": clear_cred_override,
        "port_override": port_override,
        "version_override": version_override,
        "community_override": comm_override,
        "sec_level_override": sec_level_ov,
        "username_override": username_ov,
        "auth_protocol_override": auth_proto_ov,
        "auth_password_override": auth_pw_ov,
        "priv_protocol_override": priv_proto_ov,
        "priv_password_override": priv_pw_ov,
        "context_override": context_ov,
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


def evaluate_slot_alert(slot_total: int, slot_on: int) -> bool:
    """True when one or more installed chassis slots / line cards / RSPs are not operational."""
    return bool(slot_total and slot_total > 0 and slot_on < slot_total)


def evaluate_temp_alert(temperature_c, temp_threshold: int = DEFAULT_TEMP_THRESHOLD, sensor_alert=None) -> bool:
    """True when a temperature sensor breached its device threshold or chassis peak >= temp_threshold (°C)."""
    if sensor_alert is not None:
        return bool(sensor_alert)
    return bool(temperature_c is not None and temperature_c >= temp_threshold)


def update_stack_inventory(previous: dict, current, table: str) -> dict:
    """Keep confirmed member IDs across role changes, incomplete polls and member loss.

    A member is confirmed after two reliable observations; its first appearance
    is displayed immediately but is not yet a failure baseline. Only a complete
    snapshot from the learned source may mark confirmed members as missing.
    CSS frame data describes inventory visibility only, not physical health.
    """
    previous = previous or {}
    old = previous.get("members", {})
    if current is None or (old and table != previous.get("table")):
        # A different table cannot establish loss/recovery against an old source.
        return {**previous, "status": "UNAVAILABLE"}
    if not old and len(current) < 2:
        # A singleton table alone does not establish a redundant stack.
        return {"table": table}
    members = {
        key: {"role": role, "confirmed": key in old, "missing": False}
        for key, role in current.items()
    }
    for key, row in old.items():
        if row["confirmed"] and key not in members:
            members[key] = {**row, "missing": True}
    # Never silently evict a known missing member on repeated renumbering.
    if len(members) > 32:
        return {**previous, "status": "UNAVAILABLE"}
    return {"status": "OK", "table": table, "members": members}


def stack_slot_result(inventory: dict) -> tuple:
    members = inventory.get("members", {})
    # Missing names first so the existing bounded slot_detail field retains
    # fault IDs even if a customer's stack has many learned members.
    ordered = sorted(members.items(), key=lambda item: (not item[1]["missing"], int(item[0])))
    if inventory.get("table") == "css-presence":
        detail = ", ".join(f"CSS frame {key}: {'MISSING' if row['missing'] else 'PRESENT'}"
                           for key, row in ordered)
    else:
        status = lambda row: "DOWN" if row["missing"] else "ON"
        detail = ", ".join(f"Stack member {key} ({row['role']}): {status(row)}" for key, row in ordered)
    return len(members), sum(not row["missing"] for row in members.values()), detail[:512]


def health_notice(open_count: int, sample_rows: list):
    """Top-bar Notification Bell item for SNMP PSU / CPU / temperature problems, or None."""
    if not open_count:
        return None
    def presence_warning(row):
        return row.get("slot_alert_open") and row.get("stack_source") == "css-presence"

    has_presence = any(presence_warning(r) for r in sample_rows)
    has_critical = any(r.get("psu_alert_open") or r.get("temp_alert_open")
                       or (r.get("slot_alert_open") and not presence_warning(r)) for r in sample_rows)
    names = []
    for r in sample_rows[:2]:
        label = r.get("name") or r.get("ip") or f"Device #{r.get('device_id')}"
        tags = []
        if r.get("psu_alert_open"):
            tags.append(f"PSU {r.get('psu_on', 0)}/{r.get('psu_total', 0)} ON")
        if r.get("slot_alert_open"):
            if presence_warning(r):
                tags.append(f"CSS frames {r.get('slot_on', 0)}/{r.get('slot_total', 0)} present")
                marker = ": MISSING"
            else:
                tags.append(f"Slots {r.get('slot_on', 0)}/{r.get('slot_total', 0)} OK")
                marker = ": DOWN"
            missing = [part.strip() for part in str(r.get("slot_detail") or "").split(",")
                       if part.strip().upper().endswith(marker)]
            if missing:
                tags.append("; ".join(missing[:2])[:160])
            if presence_warning(r):
                tags.append("missing from reported inventory; physical health not reported")
        if r.get("cpu_alert_open") and r.get("cpu_percent") is None:
            tags.append("CPU alert open, reading unavailable")
        if r.get("temp_alert_open") and r.get("temperature_c") is None:
            tags.append("Temperature alert open, reading unavailable")
        if r.get("cpu_alert_open") and r.get("cpu_percent") is not None:
            tags.append(f"CPU {r['cpu_percent']}%")
        if r.get("temp_alert_open") and r.get("temperature_c") is not None:
            tags.append(f"Temp {r['temperature_c']}°C")
        if r.get("last_status") == "FAILED":
            tags.append("last-known values; latest poll failed")
        elif r.get("slot_alert_open") and r.get("stack_status") == "UNAVAILABLE":
            tags.append("last-known stack state; latest stack read unavailable")
        names.append(f"{label} ({', '.join(tags)})" if tags else label)
    extra = f" + {open_count - len(names)} more" if open_count > len(names) else ""
    title = (
        "1 device has a hardware health alert (SNMP)"
        if open_count == 1
        else f"{open_count} devices have hardware health alerts (SNMP)"
    )
    if has_presence:
        only_presence = open_count <= len(sample_rows) and all(
            presence_warning(r) and not (r.get("psu_alert_open") or r.get("temp_alert_open") or r.get("cpu_alert_open"))
            for r in sample_rows
        )
        title = (
            (f"{open_count} device{'s' if open_count != 1 else ''} with a stack visibility warning (SNMP)")
            if only_presence else f"SNMP monitoring alerts ({open_count} devices)"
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
