"""SNMPv2c & SNMPv3 serializers: convert domain entities to safe JSON (never exposing secrets)."""
from core.utils import fmt_dt
from domain.snmp.rules import DEFAULT_TEMP_THRESHOLD, format_uptime


def profile_json(profile):
    """SnmpProfile -> JSON without encrypted or plaintext community / USM passwords."""
    return {
        "id": profile.id,
        "name": profile.name,
        "version": profile.version or "v2c",
        "has_community": profile.has_community,
        "sec_level": profile.sec_level or "authPriv",
        "username": profile.username or "",
        "auth_protocol": profile.auth_protocol or "SHA-256",
        "has_auth_password": profile.has_auth_password,
        "priv_protocol": profile.priv_protocol or "AES",
        "has_priv_password": profile.has_priv_password,
        "context_name": profile.context_name or "",
        "port": profile.port,
        "timeout_s": profile.timeout_s,
        "retries": profile.retries,
        "is_default": profile.is_default,
        "notes": profile.notes,
        "device_count": profile.device_count,
        "created_at": fmt_dt(profile.created_at),
    }


def device_snmp_json(cfg, default_profile=None, cpu_threshold=80):
    """DeviceSnmp -> JSON without any community string or USM passwords."""
    effective_name = cfg.profile_name or (default_profile.name if default_profile else "")
    ov_ver = cfg.effective_override_version
    if ov_ver:
        effective_version = ov_ver
    elif cfg.profile_id:
        effective_version = cfg.profile_version or "v2c"
    elif default_profile:
        effective_version = default_profile.version or "v2c"
    else:
        effective_version = ""

    return {
        "device_id": cfg.device_id,
        "enabled": cfg.enabled,
        "profile_id": cfg.profile_id,
        "profile_name": cfg.profile_name,
        "profile_version": cfg.profile_version or "",
        "default_profile": (
            {
                "id": default_profile.id,
                "name": default_profile.name,
                "port": default_profile.port,
                "version": default_profile.version or "v2c",
            }
            if default_profile
            else None
        ),
        "effective_profile_name": effective_name,
        "effective_version": effective_version,
        "has_override": cfg.has_override,
        "has_credential_override": cfg.has_credential_override,
        "version_override": ov_ver,
        "has_community_override": bool(cfg.community_override),
        "sec_level_override": cfg.sec_level_override or "authPriv",
        "username_override": cfg.username_override or "",
        "auth_protocol_override": cfg.auth_protocol_override or "SHA-256",
        "has_auth_password_override": bool(cfg.auth_password_override),
        "priv_protocol_override": cfg.priv_protocol_override or "AES",
        "has_priv_password_override": bool(cfg.priv_password_override),
        "context_override": cfg.context_override or "",
        "port_override": cfg.port_override,
        "sys_name": cfg.sys_name,
        "sys_descr": cfg.sys_descr,
        "sys_object_id": cfg.sys_object_id,
        "sys_location": cfg.sys_location,
        "sys_contact": cfg.sys_contact,
        "model_name": cfg.model_name,
        "serial_number": cfg.serial_number,
        "os_version": cfg.os_version,
        "uptime_cs": cfg.uptime_cs,
        "uptime_text": format_uptime(cfg.uptime_cs),
        "last_poll_at": fmt_dt(cfg.last_poll_at),
        "last_status": cfg.last_status,
        "last_error": cfg.last_error,
        "port_count": cfg.port_count,
        "ports_up": cfg.ports_up,
        "ports_other": cfg.ports_other,
        "ports_down": cfg.ports_down,
        "psu_total": cfg.psu_total,
        "psu_on": cfg.psu_on,
        "psu_down": cfg.psu_down,
        "psu_detail": cfg.psu_detail,
        "slot_total": cfg.slot_total,
        "slot_on": cfg.slot_on,
        "slot_down": cfg.slot_down,
        "slot_detail": cfg.slot_detail,
        "stack_status": cfg.stack_status,
        "stack_source": cfg.stack_source,
        "stack_members": cfg.stack_rows,
        "cpu_percent": cfg.cpu_percent,
        "temperature_c": cfg.temperature_c,
        "temperature_detail": cfg.temperature_detail,
        "psu_alert_open": cfg.psu_alert_open,
        "slot_alert_open": cfg.slot_alert_open,
        "cpu_alert_open": cfg.cpu_alert_open,
        "temp_alert_open": cfg.temp_alert_open,
        "cpu_threshold": cpu_threshold,
        "temp_threshold": DEFAULT_TEMP_THRESHOLD,
        "reboot_open": cfg.reboot_open,
        "reboot_detected_at": fmt_dt(cfg.reboot_detected_at),
        "reboot_prev_uptime_text": format_uptime(cfg.reboot_prev_uptime_cs),
        "reboot_ack_at": fmt_dt(cfg.reboot_ack_at),
    }


def interface_json(row):
    return {
        "index": row.index,
        "name": row.name,
        "name_source": row.name_source,
        "descr": row.descr,
        "alias": row.alias,
        "if_type": row.if_type,
        "admin_status": row.admin_status,
        "oper_status": row.oper_status,
        "speed_mbps": row.speed_mbps,
        "mtu": row.mtu,
        "mac": row.mac,
        "in_errors": row.in_errors,
        "out_errors": row.out_errors,
        "in_discards": row.in_discards,
        "out_discards": row.out_discards,
        "pvid": row.pvid,
        "tagged_vlans": row.tagged_vlans,
        "untagged_vlans": row.untagged_vlans,
        "is_physical": row.is_physical,
        "tx_power_dbm": row.tx_power_dbm,
        "rx_power_dbm": row.rx_power_dbm,
        "parent_index": row.parent_index,
        "parent_relation": row.parent_relation,
        "parent_source": row.parent_source,
        "link_status": row.link_status,
        "link_status_source": row.link_status_source,
        "protocol_status": row.protocol_status,
        "protocol_status_source": row.protocol_status_source,
    }


def neighbor_json(row):
    return {
        "protocol": row.protocol,
        "local_port": row.local_port,
        "remote_device": row.remote_device,
        "remote_port": row.remote_port,
        "remote_ip": row.remote_ip,
        "remote_descr": row.remote_descr,
    }
