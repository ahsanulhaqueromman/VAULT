"""Devices - serializers: turn domain entities into the JSON the browser receives.

Passwords never leave the server: they are replaced by yes/no flags (has_password, has_secret).
Input checks for a new or edited device are domain rules (domain/devices/rules.py validate()).
"""
from core.utils import fmt_dt

_HW_PRIORITY = ("power", "fan", "temperature", "cpu", "reboot")
_HW_ORDER = {k: i for i, k in enumerate(_HW_PRIORITY)}
_SYSLOG_LABELS = {"power": "PSU", "fan": "Fan", "temperature": "Temp", "cpu": "CPU"}


def _append_detail(existing, extra):
    extra = (extra or "").strip()
    if not extra:
        return existing
    if not existing:
        return extra[:220]
    if extra in existing:
        return existing
    return f"{existing} · {extra}"[:220]


def problem_severity_maps(snmp_health_rows=None, snmp_reboot_rows=None, syslog_alarms=None):
    """Build (by_device_id, by_device_ip, snmp_map) from fleet-wide active alert lists."""
    by_id = {}
    by_ip = {}
    snmp_map = {}

    for r in snmp_health_rows or ():
        did = r.get("device_id")
        if did is None:
            continue
        entry = {
            "psu_alert_open": bool(r.get("psu_alert_open")),
            "psu_on": r.get("psu_on", 0),
            "psu_total": r.get("psu_total", 0),
            "psu_detail": r.get("psu_detail") or "",
            "temp_alert_open": bool(r.get("temp_alert_open")),
            "temperature_c": r.get("temperature_c"),
            "temperature_detail": r.get("temperature_detail") or "",
            "cpu_alert_open": bool(r.get("cpu_alert_open")),
            "cpu_percent": r.get("cpu_percent"),
            "reboot_open": False,
        }
        snmp_map[did] = entry
        if entry["psu_alert_open"] or entry["temp_alert_open"]:
            by_id[did] = "critical"
        elif entry["cpu_alert_open"] and by_id.get(did) != "critical":
            by_id[did] = "warning"

    for r in snmp_reboot_rows or ():
        did = r.get("device_id")
        if did is None:
            continue
        entry = snmp_map.setdefault(did, {"reboot_open": True})
        entry["reboot_open"] = True
        if by_id.get(did) != "critical":
            by_id[did] = "warning"

    for a in syslog_alarms or ():
        ip = (a.get("device_ip") or "").strip()
        kind = a.get("kind") or ""
        if not ip or kind not in _SYSLOG_LABELS:
            continue
        sev = "critical" if kind in ("power", "fan", "temperature") else "warning"
        if sev == "critical" or by_ip.get(ip) != "critical":
            by_ip[ip] = sev

    return by_id, by_ip, snmp_map


def build_device_hw_alarms(
    devices,
    snmp_summaries=None,
    syslog_alarms=None,
    *,
    health_enabled=True,
    reboot_enabled=True,
):
    """Merge active SNMP health/reboot alerts and open syslog hardware alarms per device ID."""
    snmp_map = snmp_summaries or {}
    syslog_by_ip = {}
    for alarm in syslog_alarms or ():
        ip = (alarm.get("device_ip") or "").strip()
        if ip:
            syslog_by_ip.setdefault(ip, []).append(alarm)

    out = {}
    for d in devices:
        by_kind = {}
        sn = snmp_map.get(d.id)
        if sn and health_enabled:
            if sn.get("psu_alert_open"):
                psu_on = sn.get("psu_on", 0)
                psu_total = sn.get("psu_total", 0)
                psu_detail = (sn.get("psu_detail") or "").strip()
                detail = f"PSU down ({psu_on}/{psu_total} ON)" + (f" — {psu_detail}" if psu_detail else "")
                by_kind["power"] = {
                    "kind": "power",
                    "label": "PSU",
                    "severity": "critical",
                    "detail": detail[:220],
                    "source": "snmp",
                }
            if sn.get("temp_alert_open"):
                temp_c = sn.get("temperature_c")
                temp_detail = (sn.get("temperature_detail") or "").strip()
                by_kind["temperature"] = {
                    "kind": "temperature",
                    "label": f"Temp {temp_c}°C" if temp_c is not None else "Temp",
                    "severity": "critical",
                    "detail": (temp_detail or (f"High temperature ({temp_c}°C)" if temp_c is not None else "High temperature"))[:220],
                    "source": "snmp",
                }
            if sn.get("cpu_alert_open"):
                cpu_pct = sn.get("cpu_percent")
                by_kind["cpu"] = {
                    "kind": "cpu",
                    "label": f"CPU {cpu_pct}%" if cpu_pct is not None else "CPU",
                    "severity": "warning",
                    "detail": f"High CPU ({cpu_pct}%)" if cpu_pct is not None else "High CPU utilization",
                    "source": "snmp",
                }
        if sn and reboot_enabled and sn.get("reboot_open"):
            by_kind["reboot"] = {
                "kind": "reboot",
                "label": "Reboot",
                "severity": "warning",
                "detail": "Unexpected SNMP uptime reset detected",
                "source": "snmp",
            }

        for a in syslog_by_ip.get((d.ip or "").strip(), ()):
            kind = a.get("kind") or ""
            if kind not in _SYSLOG_LABELS:
                continue
            sev = "critical" if kind in ("power", "fan", "temperature") else "warning"
            raw_lbl = (a.get("label") or kind).strip()
            raw_txt = (a.get("text") or "").strip()
            detail = (f"{raw_lbl}: {raw_txt}" if raw_txt else raw_lbl)[:180]
            if kind in by_kind:
                by_kind[kind]["detail"] = _append_detail(by_kind[kind]["detail"], detail)
                if sev == "critical":
                    by_kind[kind]["severity"] = "critical"
            else:
                by_kind[kind] = {
                    "kind": kind,
                    "label": _SYSLOG_LABELS[kind],
                    "severity": sev,
                    "detail": detail,
                    "source": "syslog",
                }

        if by_kind:
            out[d.id] = sorted(by_kind.values(), key=lambda x: _HW_ORDER.get(x["kind"], 99))
    return out


def device_json(device, hw_alarms=None):
    """One device (domain.devices.entities.Device) as sent to the browser."""
    row = {"id": device.id, "name": device.name, "ip": device.ip, "device_type": device.device_type,
           "port": device.port, "username": device.username, "command": device.command,
           "last_status": device.last_status, "last_run": fmt_dt(device.last_run),
           "backup_enabled": device.backup_enabled,
           "has_password": device.has_password, "has_secret": device.has_secret,
           "schedule_override": device.schedule_override, "schedule_days": device.schedule_days,
           "schedule_time": device.schedule_time, "created_at": fmt_dt(device.created_at),
           "created_by": device.created_by_name or "Unknown"}
    if hw_alarms is not None:
        row["hw_alarms"] = hw_alarms
    return row


def credential_group_json(group):
    return {"credential_id": group.credential_id, "username": group.username, "count": group.count,
            "ids": [d["id"] for d in group.devices], "devices": [{"name": d["name"], "ip": d["ip"]} for d in group.devices]}


def tool_dates(rows, *fields):
    """Use the same Bangladesh-local timestamps as the inventory and live SNMP table."""
    for row in rows:
        for key in fields:
            row[key] = fmt_dt(row.get(key))
