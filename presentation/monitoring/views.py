"""Monitoring - HTTP layer: /api/ping (ping column), /api/power (Power column, SNMP), /api/dashboard
(Dashboard numbers) and /api/dashboard/ssh (the Active Sessions card, refreshed on its own every 10 s)."""
from django.http import JsonResponse

from config import container
from core.api import api
from core.utils import parse_json
from presentation.shared.audit import record_audit

backup_jobs = container.backup_jobs()
selectors = container.monitoring_queries()
services = container.monitoring_services()


@api(GET="viewer")
def ping_all(request):
    """Ping devices in parallel -> {device id: {up, ms}}. ?ids=1,2,3 pings only those (rows on screen)."""
    wanted = {int(x) for x in (request.GET.get("ids") or "").split(",") if x.strip().isdigit()}
    return JsonResponse(services.ping_devices(wanted))


@api(GET="viewer")
def dashboard(request):
    """Numbers for the Dashboard graphs: backups per day, uptime history, vendors, next scheduled run."""
    backup_jobs.close_stale_jobs()          # a job whose process died is not shown as running
    return JsonResponse(selectors.dashboard(show_internals=request.user.has_role("admin")))


@api(GET="admin")
def dashboard_ssh(request):
    """Administrators: who is signed in to a device right now (the Dashboard's Active Sessions card)."""
    return JsonResponse({"ssh": selectors.active_sessions()})


power = container.power_monitoring()


@api(GET="viewer")
def power_status(request):
    """The Power column: {device id: {status, ok, fault, total, psus, checked ...}} from the last SNMP check."""
    return JsonResponse(power.power_map())


@api(POST="operator")
def power_check(request):
    """Check now: read the power supplies of every device (or {"ids": [...]}) in the background."""
    data = parse_json(request)
    ids = [int(i) for i in data.get("ids") or [] if str(i).isdigit()] or None
    started = power.start_check(ids)
    if started:
        record_audit(request, "power.check", "power supplies", f"{len(ids)} devices" if ids else "all devices")
    return JsonResponse({"started": started}, status=202 if started else 409)


@api(GET="admin", PUT="admin")
def power_settings(request):
    """System Settings > Power monitoring (SNMP). The SNMP secrets are write-only."""
    if request.method == "PUT":
        on = power.save_settings(parse_json(request))
        record_audit(request, "settings.update", "power monitoring (SNMP)", "on" if on else "off")
    return JsonResponse(power.settings_for_page())
