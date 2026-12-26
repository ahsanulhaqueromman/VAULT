"""Monitoring - HTTP layer: /api/ping (ping column), /api/dashboard (Dashboard numbers) and
/api/dashboard/ssh (the Active Sessions card, refreshed on its own every 10 s). The use cases are
application/monitoring; this module only turns their datetimes into text."""
from django.http import JsonResponse

from config import container
from core.api import api
from core.utils import fmt_dt
from domain.snmp.rules import format_uptime

monitoring = container.monitoring()


def _ssh(card):
    """The Active Sessions card with its times as text (None stays None)."""
    if card:
        card = {**card, "rows": [{**r, "since": fmt_dt(r["since"]), "last": fmt_dt(r["last"])} for r in card["rows"]]}
    return card


_MAX_BIGINT = (1 << 63) - 1


@api(GET="viewer")
def ping_all(request):
    """Ping devices in parallel -> {device id: {up, ms}}. ?ids=1,2,3 pings only those (rows on screen)."""
    wanted = {n for x in (request.GET.get("ids") or "").split(",")
              if (s := x.strip()).isascii() and s.isdigit() and 1 <= (n := int(s)) <= _MAX_BIGINT}
    return JsonResponse(monitoring.ping(wanted))


@api(GET="viewer")
def dashboard(request):
    """Numbers for the Dashboard graphs: backups per day, uptime history, vendors, next scheduled run."""
    data = monitoring.dashboard(show_internals=request.user.has_role("admin"))
    data["ping"] = [{**p, "ts": fmt_dt(p["ts"])} for p in data["ping"]]
    for key in ("offline", "failed"):
        data["attention"][key] = [{**r, "ts": fmt_dt(r["ts"])} for r in data["attention"][key]]
    hw = data["attention"]["hardware"]
    if hw:
        hw["rows"] = [{**r, "first_at": fmt_dt(r["first_at"]), "last_at": fmt_dt(r["last_at"])} for r in hw["rows"]]
        hw["can_dismiss"] = request.user.has_role("admin")
    if data["health"]["syslog"]:
        data["health"]["syslog"]["heartbeat"] = fmt_dt(data["health"]["syslog"]["heartbeat"])
    data["ssh"] = _ssh(data["ssh"])
    data["age"]["oldest"] = [{**r, "ts": fmt_dt(r["ts"])} for r in data["age"]["oldest"]]
    recovery = data["age"]["recovery"]
    for key in ("oldest_check", "oldest_snapshot"):
        recovery[key] = fmt_dt(recovery[key])
    rv = data["attention"]["review"]
    if rv:
        rv["rows"] = [{**r, "at": fmt_dt(r["at"])} for r in rv["rows"]]
        rv["can_review"] = request.user.has_role("operator")
    rb = data["attention"].get("reboots")
    if rb:
        rb["rows"] = [
            {
                **r,
                "reboot_detected_at": fmt_dt(r["reboot_detected_at"]),
                "prev_uptime_text": format_uptime(r.get("reboot_prev_uptime_cs")),
                "uptime_text": format_uptime(r.get("uptime_cs")),
            }
            for r in rb["rows"]
        ]
        rb["can_ack"] = request.user.has_role("operator")
    sh = data["attention"].get("snmp_health")
    if sh:
        sh["rows"] = [{**r, "last_poll_at": fmt_dt(r.get("last_poll_at"))} for r in sh["rows"]]
    if data["break_glass"]:
        for group in (data["break_glass"], data["break_glass"]["separate"]):
            group["rows"] = [{**r, "at": fmt_dt(r["at"])} for r in group["rows"]]
    if data["unsaved"]:
        data["unsaved"]["rows"] = [{**r, "ts": fmt_dt(r["ts"]),
                                    "backup": {**r["backup"], "at": fmt_dt(r["backup"]["at"])} if r.get("backup") else None}
                                   for r in data["unsaved"]["rows"]]
    return JsonResponse(data)


@api(GET="admin")
def dashboard_ssh(request):
    """Administrators: who is signed in to a device right now (the Dashboard's Active Sessions card)."""
    return JsonResponse({"ssh": _ssh(monitoring.active_sessions())})
