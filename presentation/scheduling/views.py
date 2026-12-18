"""Scheduling - HTTP layer: /api/settings (the Settings page). The use cases are application/scheduling."""
from datetime import datetime, timezone as dt_timezone

from django.http import JsonResponse

from config import container
from core.api import api
from core.utils import fmt_dt, parse_json
from presentation.shared.audit import record_audit
from presentation.shared.notifications import clear_notif_cache

scheduling = container.scheduling()


@api(GET="admin", PUT="admin")
def settings_view(request):
    """GET: settings + scheduler status for the Settings page. PUT: validate and save the form."""
    if request.method == "PUT":
        data = parse_json(request)
        before = scheduling.current()
        saved = scheduling.save_settings(data)
        record_audit(request, "settings.update", "scheduler settings", ", ".join(sorted(str(k) for k in data)[:20]))
        if saved["change_backup"] != before["change_backup"]:
            record_audit(request, "settings.change_backup", "backup on configuration change",
                         "turned on" if saved["change_backup"] == "1" else "turned off")
        if saved["hardware_alarms"] != before["hardware_alarms"]:
            record_audit(request, "settings.hardware_alarms", "hardware alarms",
                         "turned on" if saved["hardware_alarms"] == "1" else "turned off")
        if saved["alarm_sound"] != before.get("alarm_sound", "1"):
            record_audit(request, "settings.alarm_sound", "hardware alarm ringing",
                         "turned on" if saved["alarm_sound"] == "1" else "turned off")
        if saved["change_alert"] != before["change_alert"]:
            record_audit(request, "settings.change_alert", "changes to review",
                         "turned on" if saved["change_alert"] == "1" else "turned off")
        if saved["break_glass"] != before["break_glass"]:
            record_audit(request, "settings.break_glass", "login without RADIUS alarm",
                         "turned on" if saved["break_glass"] == "1" else "turned off")
        if saved["device_down_alert"] != before["device_down_alert"]:
            record_audit(request, "settings.device_down_alert", "device down and recovery alerts",
                         "turned on" if saved["device_down_alert"] == "1" else "turned off")
        if saved["device_down_sound"] != before["device_down_sound"]:
            record_audit(request, "settings.device_down_sound", "device down alert sound",
                         "turned on" if saved["device_down_sound"] == "1" else "turned off")
        if saved["snmp_poll_on"] != before.get("snmp_poll_on", "0"):
            record_audit(request, "settings.snmp_poll", "SNMP periodic inventory poll",
                         "turned on" if saved["snmp_poll_on"] == "1" else "turned off")
        if saved["snmp_reboot_alert"] != before.get("snmp_reboot_alert", "1"):
            record_audit(request, "settings.snmp_reboot_alert", "SNMP unexpected reboot alert",
                         "turned on" if saved["snmp_reboot_alert"] == "1" else "turned off")
        if saved["snmp_health_alert"] != before.get("snmp_health_alert", "1"):
            record_audit(request, "settings.snmp_health_alert", "SNMP PSU & CPU health alerts",
                         "turned on" if saved["snmp_health_alert"] == "1" else "turned off")
        if saved["snmp_cpu_threshold"] != before.get("snmp_cpu_threshold", "80"):
            container.snmp().reevaluate_cpu_alerts()
            record_audit(request, "settings.snmp_cpu_threshold", "SNMP CPU alert threshold",
                         f"{saved['snmp_cpu_threshold']}%")
        clear_notif_cache()
        return JsonResponse({"ok": True})
    page = scheduling.settings_page()
    last = page.pop("last_run")
    page["sched_last_text"] = fmt_dt(datetime.fromtimestamp(last, dt_timezone.utc)) if last > 0 else ""
    try:
        change_last = float(page.pop("change_backup_last") or 0)
    except ValueError:
        change_last = 0
    page["change_backup_last_text"] = fmt_dt(datetime.fromtimestamp(change_last, dt_timezone.utc)) if change_last else ""
    page.pop("change_backup_since", None)
    return JsonResponse(page)
