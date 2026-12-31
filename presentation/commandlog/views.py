"""Command History API (administrators only). The page is presentation/templates/radius/commands.html.

    /api/radius/commands              GET  ?hours=24|168|720|2160|8760 or ?from=&to= (dates) &q= &kind=
                                           events + totals + receiver state (period: core/period.py)
    /api/radius/commands?format=csv   GET  the same filter as a CSV file (up to 50,000 rows)
    /api/radius/commands/sessions     GET  ?hours= &q= &user= &device=   sessions (login to logout); with user=
                                           or device=, or &export=1 (PDF export), each session also carries
                                           its commands
    /api/radius/commands/report       GET  ?group=session|user|device|action&page=&size=&report=&q=&filter=&row=
    /api/radius/commands/report/export GET redacted CSV for a prepared report
    /api/radius/commands/notes/<rejected|dropped>/dismiss  POST  clear that note (it comes back with the next one)
    /api/hardware-alarms/<id>/silence  POST  stop one alarm ringing in the browser (operators; stays open)
    /api/hardware-alarms/silence       POST  stop every ringing alarm (operators)
    /api/hardware-alarms/<id>/dismiss  POST  close an open hardware alarm the device will not clear itself
                                           (the Dashboard's Needs attention; the alarms are read from syslog)
"""
import csv
from datetime import datetime, timezone as dt_timezone

from django.http import Http404, HttpResponse, JsonResponse, StreamingHttpResponse
from django.utils import timezone

from config import container
from core import period as periods
from core.api import ApiError, api
from core.utils import DT_FORMAT, csv_safe
from domain.commandlog.syslog_parsers import command_mode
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
    if request.GET.get("hours") == "all":
        return {"hours": 24, "since": datetime(1970, 1, 1, tzinfo=dt_timezone.utc), "until": None}, {
            "hours": "all", "from": "", "to": "", "label": "in all retained history"}
    p = periods.from_request(request)
    return {"hours": p["hours"] or 24, "since": p["since"], "until": p["until"]}, periods.public(p)


@api(GET="admin")
def commands(request):
    search, kind = request.GET.get("q", ""), request.GET.get("kind", "")
    when, shown = _period(request)
    if request.GET.get("format") == "csv":
        return _csv(session_log.history(q=search, kind=kind, limit=CSV_LIMIT, **when))
    data = {} if request.GET.get("receiver_only") == "1" else session_log.history(q=search, kind=kind, **when)
    for e in data.get("events", []):
        e["ts"] = _when(e["ts"])
    status = session_log.receiver_status()
    status["heartbeat"], status["rejected_at"] = _when(status.get("heartbeat")), _when(status.get("rejected_at"))
    if request.GET.get("receiver_only") == "1":
        try:
            number, size = int(request.GET.get("page", 1)), int(request.GET.get("size", 10))
        except ValueError:
            raise ApiError(400, "Invalid device page.")
        sources, data["pagination"] = session_log.source_page(number, size if size in (10, 50, 100) else 10)
    else:
        sources = session_log.sources()
    for s in sources:
        s["first_seen"], s["last_seen"] = _when(s["first_seen"]), _when(s["last_seen"])
    return JsonResponse({**data, "receiver": status, "sources": sources, "period": shown})


@api(POST="admin")
def dismiss_note(request, note):
    if not session_log.dismiss_note(note):
        raise Http404
    record_audit(request, "syslog.dismiss_note", note, "Dismissed syslog notice")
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


def _report_time(item):
    if not item:
        return ""
    if isinstance(item, str):
        item = datetime.fromisoformat(item.replace("Z", "+00:00"))
    return _when(item)


def _report_command(event):
    event["ts"] = _report_time(event.get("ts"))
    # Decorate existing reports as well as new ones, leaving audit kinds and filters intact.
    if event.get("kind") not in ("change", "command"):
        return
    mode = event.get("mode_action")
    if not mode and not event.get("shortened"):
        mode = command_mode(event.get("command"), event.get("vendor"))
    if mode:
        event["mode_action"] = mode
        if mode == "config-entry":
            event["config_mode"] = True


def _report_session(s):
    for key in ("start", "end", "last"):
        s[key] = _report_time(s.get(key))
    if s.get("latest"):
        _report_command(s["latest"])
    for event in s.get("events", []):
        _report_command(event)
    return s


@api(GET="admin")
def session_report(request):
    """Server-side session pages tied to a stable report generation."""
    service = container.session_reports()
    when, shown = _period(request)
    q = request.GET.get("q", "").strip()[:100]
    scope = service.scope_key(shown)
    try:
        report_id = int(request.GET.get("report", "0"))
        number = int(request.GET.get("page", "1"))
        size = int(request.GET.get("size", "10"))
        row = int(request.GET.get("row", "0"))
    except ValueError:
        raise ApiError(400, "Invalid report page.")
    if not (0 <= report_id < 2**63 and 0 <= row < 2**63):
        raise ApiError(400, "Invalid report identifier.")
    if row and not report_id:
        raise ApiError(400, "Select a report before opening a session.")
    if not report_id:
        # Run request_report outside read_transaction so QUEUE_LOCK releases before reading pages.
        now = timezone.now()
        until = min(when["until"] or now, now)
        created = service.request_report(request.user.pk, scope, {"since": when["since"].isoformat(),
            "until": until.isoformat(), "now": now.isoformat(), "include_open": when["until"] is None,
            "public": shown}, refresh=request.GET.get("refresh") == "1")
        if created is None:
            raise ApiError(429, "Session report queue is busy. Try again shortly.")
        if created.state != "ready":
            return JsonResponse({"report": created.pk, "state": created.state, "period": shown},
                                status=202 if created.state != "failed" else 200)
        report_id = created.pk
    with service.read_transaction():
        report = service.get(request.user.pk, report_id, scope, lock=True)
        if report is None:
            raise ApiError(404, "This report expired. Refresh to create a new report.")
        if report.state != "ready":
            return JsonResponse({"report": report.pk, "state": report.state, "period": shown},
                                status=202 if report.state != "failed" else 200)
        changes_only = request.GET.get("changes_only") == "1"
        if row:
            locate = request.GET.get("locate") == "1"
            if request.GET.get("group") == "command_sessions":
                item = service.detail(report, row, number, size, changes_only,
                                      command_filter=request.GET.get("filter", ""), q=q, locate_match=locate)
            else:
                item = service.detail(report, row, number, size, changes_only, q if locate else "")
            if item is None:
                raise Http404
            return JsonResponse({"report": report.pk, "state": "ready", "session": _report_session(item), "period": shown})
        result = service.page(report, number, size, result=request.GET.get("filter", ""),
                              user=request.GET.get("user", "").strip()[:64], device=request.GET.get("device", "").strip()[:45],
                              group=request.GET.get("group", "session"), focus=request.GET.get("focus", "")[:200],
                              q=q, changes_only=changes_only, printing=request.GET.get("print") == "1")
        for item in result.get("sessions", []):
            _report_session(item)
        for action in result.get("actions", []):
            _report_command(action)
        for group in result.get("groups", []):
            group["last"] = _report_time(group["last"])
        return JsonResponse({**result, "period": shown, "state": "ready", "as_of": report.period.get("now")})


@api(GET="admin")
@container.session_reports().read_transaction
def session_report_export(request):
    service = container.session_reports()
    _, shown = _period(request)
    scope = service.scope_key(shown)
    q = request.GET.get("q", "").strip()[:100]
    try:
        identifier = int(request.GET.get("report", "0"))
    except ValueError:
        raise ApiError(400, "Invalid session report.")
    if not 0 < identifier < 2**63:
        raise ApiError(400, "Invalid session report.")
    report = service.get(request.user.pk, identifier, scope, lock=True)
    if not report or report.state != "ready":
        raise ApiError(404, "The report is not ready or has expired. Refresh to rebuild it.")
    service.export_lease(report)
    result = request.GET.get("filter", "")
    actions = request.GET.get("group") in ("action", "command_sessions")
    user = request.GET.get("user", "").strip()[:64]
    device = request.GET.get("device", "").strip()[:45]
    issues = list(report.coverage.get("unavailable", ()))
    if report.coverage.get("truncated"):
        issues.append("Result limit reached")
    if dropped := report.coverage.get("dropped"):
        issues.append(f"{dropped} syslog messages dropped across the receiver")
    coverage = "Sources available" if report.coverage.get("complete") else "Partial: " + ", ".join(issues)
    class Echo:
        def write(self, value):
            return value
    def content():
        writer = csv.writer(Echo())
        header = ["Time", "User", "Device", "Device IP", "From", "Type", "Command", "Result", "Coverage"]
        if actions:
            header.extend(["Source basis", "Risky", "Report session", "Command number"])
        yield "\ufeff" + writer.writerow(header)
        if actions:
            for event in service.export_actions(report, result, q, user, device):
                basis = "Session" if event["session_source"] else "Command" if event["source_ip"] else "Not recorded"
                if event.get("ambiguous_source"):
                    basis = "Multiple possible sources"
                cells = (event["username"], event["device"], event["device_ip"], event["source_ip"],
                         event.get("save") or event["kind"], event["command"], event.get("result"), coverage,
                         basis, "Yes" if event.get("risky") else "No", event["report_row_id"], event["position"] + 1)
                yield writer.writerow([_report_time(event["ts"]), *(csv_safe(str(v or "")) for v in cells)])
            return
        for session, events in service.export_rows(report, result, q, user, device):
            common = [session.get("username", ""), session.get("device", ""), session.get("device_ip", ""), session.get("source_ip", "")]
            def line(at, kind, command="", status="", source=None):
                fields = [*common[:3], source or common[3], kind, command, status, coverage]
                return writer.writerow([_report_time(at), *(csv_safe(str(v or "")) for v in fields)])
            yield line(session.get("start"), "login" if session.get("login_seen") else "session-start", status=session.get("status", ""))
            for event in events:
                yield line(event.get("ts"), event.get("kind", ""), event.get("command", ""), event.get("result", ""), event.get("source_ip"))
            if session.get("end"):
                yield line(session["end"], "logout")
    response = StreamingHttpResponse(content(), content_type="text/csv; charset=utf-8")
    filename = "vault-actions.csv" if actions else "vault-session-history.csv"
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["Cache-Control"] = "no-store, private"
    return response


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
