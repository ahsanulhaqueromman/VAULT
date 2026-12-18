"""SNMPv2c serializers: convert domain entities to safe JSON (never exposing community strings)."""
from core.utils import fmt_dt
from domain.snmp.rules import DEFAULT_TEMP_THRESHOLD, format_uptime


def profile_json(profile):
    """SnmpProfile -> JSON without the encrypted or plaintext community string."""
    return {
        "id": profile.id,
        "name": profile.name,
        "has_community": profile.has_community,
        "port": profile.port,
        "timeout_s": profile.timeout_s,
        "retries": profile.retries,
        "is_default": profile.is_default,
        "notes": profile.notes,
        "device_count": profile.device_count,
        "created_at": fmt_dt(profile.created_at),
    }


def device_snmp_json(cfg, default_profile=None, cpu_threshold=80):
    """DeviceSnmp -> JSON without any community string."""
    effective_name = cfg.profile_name or (default_profile.name if default_profile else "")
    return {
        "device_id": cfg.device_id,
        "enabled": cfg.enabled,
        "profile_id": cfg.profile_id,
        "profile_name": cfg.profile_name,
        "default_profile": (
            {"id": default_profile.id, "name": default_profile.name, "port": default_profile.port}
            if default_profile
            else None
        ),
        "effective_profile_name": effective_name,
        "has_override": cfg.has_override,
        "has_community_override": bool(cfg.community_override),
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
        "ports_down": cfg.ports_down,
        "psu_total": cfg.psu_total,
        "psu_on": cfg.psu_on,
        "psu_down": cfg.psu_down,
        "psu_detail": cfg.psu_detail,
        "cpu_percent": cfg.cpu_percent,
        "temperature_c": cfg.temperature_c,
        "temperature_detail": cfg.temperature_detail,
        "psu_alert_open": cfg.psu_alert_open,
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
        "is_physical": row.is_physical,
        "tx_power_dbm": row.tx_power_dbm,
        "rx_power_dbm": row.rx_power_dbm,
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
