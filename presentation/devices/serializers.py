"""Devices - serializers: turn domain entities into the JSON the browser receives.

Passwords never leave the server: they are replaced by yes/no flags (has_password, has_secret).
Input checks for a new or edited device are domain rules (domain/devices/rules.py validate()).
"""
from django.utils import timezone

from core.utils import fmt_dt


def device_json(device):
    """One device (domain.devices.entities.Device) as sent to the browser."""
    now = timezone.now()
    return {"id": device.id, "name": device.name, "ip": device.ip, "device_type": device.device_type,
            "port": device.port, "username": device.username, "command": device.command,
            "last_status": device.last_status, "last_run": fmt_dt(device.last_run),
            "has_password": device.has_password, "has_secret": device.has_secret,
            "schedule_override": device.schedule_override, "schedule_days": device.schedule_days,
            "schedule_time": device.schedule_time,
            "maintenance_until": fmt_dt(device.maintenance_until),
            "maintenance_reason": device.maintenance_reason or "",
            "in_maintenance": device.in_maintenance(now),
            "created_at": fmt_dt(device.created_at),
            "created_by": device.created_by_name or "Unknown"}


def credential_group_json(group):
    return {"credential_id": group.credential_id, "username": group.username, "count": group.count,
            "ids": [d["id"] for d in group.devices], "devices": [{"name": d["name"], "ip": d["ip"]} for d in group.devices]}
