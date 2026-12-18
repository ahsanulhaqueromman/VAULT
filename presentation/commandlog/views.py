"""Command History API (administrators only). The page is presentation/templates/radius/commands.html.

    /api/radius/commands              GET  ?hours=24|168|720|2160|8760 or ?from=&to= (dates) &q= &kind=
                                           events + totals + receiver state (period: core/period.py)
    /api/radius/commands?format=csv   GET  the same filter as a CSV file (up to 50,000 rows)
    /api/radius/commands/sessions     GET  ?hours= &q= &user= &device=   sessions (login to logout); with user=
                                           or device=, or &export=1 (PDF export), each session also carries
                                           its commands
    /api/radius/commands/notes/<rejected|dropped>/dismiss  POST  clear that note (it comes back with the next one)
    /api/hardware-alarms/<id>/silence  POST  stop one alarm ringing in the browser (operators; stays open)
    /api/hardware-alarms/silence       POST  stop every ringing alarm (operators)
    /api/hardware-alarms/<id>/dismiss  POST  close an open hardware alarm the device will not clear itself
                                           (the Dashboard's Needs attention; the alarms are read from syslog)
"""
import csv

from django.http import Http404, HttpResponse, JsonResponse
from django.utils import timezone

from config import container
from core import period as periods
from core.api import api
from core.utils import DT_FORMAT, csv_safe
from presentation.shared.audit import record_audit
from presentation.shared.notifications import clear_notif_cache

session_log = container.session_log()

CSV_LIMIT = 50000


def _when(value):
    if not value:
        return ""
    if timezone.is_aware(value):
        value = timezone.localtime(value)
    return value.strftime(DT_FORMAT)


def _period(request):
    """(keyword arguments for the selectors, the period as the browser gets it back)"""
    p = periods.from_request(request)
    return {"hours": p["hours"] or 24, "since": p["since"], "until": p["until"]}, periods.public(p)


@api(GET="admin")
def commands(request):
    search, kind = request.GET.get("q", ""), request.GET.get("kind", "")
    when, shown = _period(request)
    if request.GET.get("format") == "csv":
        return _csv(session_log.history(q=search, kind=kind, limit=CSV_LIMIT, **when))
    data = session_log.history(q=search, kind=kind, **when)
    for e in data["events"]:
        e["ts"] = _when(e["ts"])
    status = session_log.receiver_status()
    status["heartbeat"], status["rejected_at"] = _when(status.get("heartbeat")), _when(status.get("rejected_at"))
    sources = session_log.sources()
    for s in sources:
        s["first_seen"], s["last_seen"] = _when(s["first_seen"]), _when(s["last_seen"])
    return JsonResponse({**data, "receiver": status, "sources": sources, "period": shown})


@api(POST="admin")
def dismiss_note(request, note):
    if not session_log.dismiss_note(note):
        raise Http404
    return JsonResponse({"ok": True})


@api(POST="admin")
def dismiss_alarm(request, alarm_id):
    closed = session_log.dismiss_alarm(alarm_id, request.user.username)
    if closed is None:
        raise Http404
    what = f"{closed['kind']} {closed['part']}".strip()
    record_audit(request, "hardware_alarm.dismiss", closed["device_ip"], what)
    clear_notif_cache()
    return JsonResponse({"ok": True})


@api(POST="operator")
def silence_alarm(request, alarm_id):
    """Stop one hardware alarm ringing on every screen (it stays open until the device clears it)."""
    done = session_log.silence_alarm(alarm_id, request.user.username)
    if done is None:
        raise Http404
    record_audit(request, "hardware_alarm.silence", done["device_ip"], f"{done['kind']} {done['part']}".strip())
    clear_notif_cache()
    return JsonResponse({"ok": True})


@api(POST="operator")
def silence_all_alarms(request):
    """Stop every ringing hardware alarm."""
    count = session_log.silence_all_alarms(request.user.username)
    if count:
        record_audit(request, "hardware_alarm.silence", "all ringing alarms", f"{count} alarm(s)")
        clear_notif_cache()
    return JsonResponse({"ok": True, "count": count})


@api(POST="admin")
def acknowledge_break_glass(request, row_id):
    done = session_log.acknowledge_break_glass(row_id, request.user.username)
    if done is None:
        raise Http404
    record_audit(request, "break_glass.acknowledge", done["device_ip"], f"login as {done['username']}")
    clear_notif_cache()
    return JsonResponse({"ok": True})


@api(GET="admin")
def sessions(request):
    user = request.GET.get("user", "").strip()[:64]
    device = request.GET.get("device", "").strip()[:45]
    when, shown = _period(request)
    # ?export=1 (the Session Log "Export PDF" button): every matching session's commands, not just one
    # user's or one device's - the same cost as the normal list (events are already built), just not stripped.
    with_events = bool(user or device or request.GET.get("export"))
    data = session_log.sessions(q=request.GET.get("q", ""), user=user, device=device, with_events=with_events, **when)
    for s in data["sessions"]:
        for key in ("start", "end", "last"):
            s[key] = _when(s[key])
        for e in s["events"]:
            e["ts"] = _when(e["ts"])
    return JsonResponse({**data, "user": user, "device": device, "period": shown})


def _csv(data):
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    stamp = timezone.localtime().strftime("%Y%m%d-%H%M")
    response["Content-Disposition"] = f'attachment; filename="command-history-{stamp}.csv"'
    response["Cache-Control"] = "no-store, private"
    response.write("﻿")                       # so Excel reads the file as UTF-8
    out = csv.writer(response)
    out.writerow(["Time", "User", "Device", "Device IP", "From", "Type", "Command", "Result"])
    for e in data["events"]:
        # every text cell: the From address and the kind come from device syslog too
        out.writerow([_when(e["ts"]), *(csv_safe(e[k]) for k in ("username", "device", "device_ip", "source_ip",
                                                                 "kind", "command", "result"))])
    return response
