"""Scheduling - HTTP layer: /api/settings (the Settings page). The use cases are application/scheduling."""
import base64
import binascii
from datetime import datetime, timezone as dt_timezone
from io import BytesIO

from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.templatetags.static import static
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe
from PIL import Image

from config import container
from core.api import ApiError, api
from core.utils import fmt_dt, parse_json
from presentation.shared.audit import record_audit
from presentation.shared.notifications import clear_notif_cache

scheduling = container.scheduling()
LOGO_KEY = "site_logo_png"


@never_cache
@require_safe
def site_logo(request):
    """Public because the sign-in screen displays the same mark as the sidebar."""
    logo = scheduling.store.get(LOGO_KEY)
    if not logo:
        return HttpResponseRedirect(static("img/bdren-logo.png"))
    return HttpResponse(base64.b64decode(logo), content_type="image/png")


def _encode_logo(data):
    # Only accept a small RGBA canvas. Never parse uploaded image files on the server.
    width, height, pixels = data.get("width"), data.get("height"), data.get("pixels")
    if not (type(width) is int and 1 <= width <= 360 and type(height) is int and 1 <= height <= 232
            and isinstance(pixels, str) and len(pixels) <= 445440):
        raise ApiError(400, "Invalid logo dimensions or data.")
    try:
        raw = base64.b64decode(pixels, validate=True)
    except (ValueError, binascii.Error):
        raise ApiError(400, "Invalid logo data.") from None
    if len(raw) != width * height * 4:
        raise ApiError(400, "Invalid logo size.")
    image = Image.frombytes("RGBA", (width, height), raw)
    if not image.getbbox():
        raise ApiError(400, "Choose a logo with visible content.")
    output = BytesIO()
    image.save(output, format="PNG")
    return base64.b64encode(output.getvalue()).decode("ascii")


@api(PUT="admin", DELETE="admin")
def update_logo(request):
    reset = request.method == "DELETE"
    logo = "" if reset else _encode_logo(parse_json(request))
    scheduling.store.put({LOGO_KEY: logo})
    record_audit(request, "settings.logo", "site logo", "restored default" if reset else "updated")
    return JsonResponse({"ok": True})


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
