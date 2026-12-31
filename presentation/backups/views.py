"""Backups - HTTP layer: /api/backup, /api/jobs, /api/logs, /api/backups, /api/diff and the reports.

The use cases are application/backups (reached through config/container.py); this module reads the request,
records who did what (presentation/shared/audit.py), turns datetimes into text and answers.
"""
import csv
import io
import logging
import threading

from django.core.cache import cache
from django.http import FileResponse, HttpResponse, JsonResponse
from django.utils import timezone

from config import container
from core.api import ApiError, actor_of, api
from core.utils import csv_safe, fmt_dt, fmt_dt_ampm, parse_json
from domain.backups import rules
from domain.shared.pagination import PageRequest
from presentation.shared.audit import record_audit
from presentation.shared.notifications import NOTIF_KEYS, clear_notif_cache

backups_uc = container.backups()
_ZIP_SEM = threading.BoundedSemaphore(2)
_SEARCH_SEM = threading.BoundedSemaphore(3)


def _masked(request):
    """Keep the existing masking policy for comparisons, search, reports and export."""
    return not request.user.has_role("admin")


def _text(body):
    return HttpResponse(body, content_type="text/plain; charset=utf-8")


# ---------- jobs ----------
@api(POST="operator")
def start_backup(request):
    """Start a backup of the selected devices (all devices when none are selected)."""
    payload = parse_json(request)
    force_ssh = payload.get("force_ssh") is True
    if "confirm_smaller_for" in payload:
        if force_ssh:
            raise ApiError(400, "A smaller configuration approval cannot skip reachability checks")
        job_id, _ = backups_uc.start_reduced(payload.get("ids"), payload["confirm_smaller_for"], actor_of(request))
        return JsonResponse({"job": job_id})  # approval audited in the job creation transaction
    job_id, count = backups_uc.start(payload.get("ids"), force_ssh, request.user.username)
    record_audit(request, "backup.manual_force_start" if force_ssh else "backup.manual_start",
                 f"{count} device(s)", f"job_id={job_id}; force_ssh={force_ssh}")
    return JsonResponse({"job": job_id})


@api(GET="viewer")
def job_active(request):
    """The backup that is running right now (started by anyone, or by the schedule); job is null when idle."""
    return JsonResponse(backups_uc.running())


@api(POST="operator")
def job_cancel(request):
    """Stop the running backup: devices that have not started are skipped."""
    job_id = backups_uc.stop()
    record_audit(request, "backup.stop", f"job {job_id}", "Stop requested from the Devices page")
    return JsonResponse({"job": job_id})


@api(GET="viewer")
def job_status(request, job_id):
    """Progress of a backup job; the results are sent once it has finished."""
    return JsonResponse(backups_uc.progress(job_id))


@api(GET="viewer")
def jobs_history(request):
    """Backup Jobs page: the latest runs (up to ?limit=, max 200) with totals, duration and problem devices."""
    return JsonResponse(backups_uc.history(request.GET.get("limit"), paging=PageRequest.optional(request.GET),
                                           retry=PageRequest.optional(request.GET, "retry_")))


# ---------- activity log ----------
def _log_filter(request):
    """?status=, ?period=24H|7D|30D|90D|ALL, ?q= -> (status, period, q)."""
    return request.GET.get("status"), request.GET.get("period"), request.GET.get("q")


@api(GET="viewer")
def logs(request):
    """Page the matching events or stream a complete CSV without buffering the full report."""
    if request.GET.get("format") == "csv":
        from django.http import StreamingHttpResponse

        class Echo:
            def write(self, value):
                return value

        def content():
            writer = csv.writer(Echo())
            yield "\ufeff" + writer.writerow(["ts", "name", "ip", "status", "message"])
            for ts, *fields in backups_uc.export_logs(*_log_filter(request)):
                yield writer.writerow([fmt_dt_ampm(ts), *(csv_safe(value) for value in fields)])

        response = StreamingHttpResponse(content(), content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="dbms-logs-{timezone.localdate()}.csv"'
        response["Cache-Control"] = "private, no-store"
        return response
    return JsonResponse(backups_uc.logs(*_log_filter(request), request.GET.get("limit"),
                                         paging=PageRequest.optional(request.GET)), safe=False)


@api(GET="viewer")
def logs_summary(request):
    """Counts for the Activity Logs tiles."""
    return JsonResponse(backups_uc.log_summary(*_log_filter(request)))


@api(GET="admin")
def audit_events(request):
    """Admin-only audit trail: every administrative action in one list, the panel's own (devices, backups,
    settings, panel users) and the changes made on the RADIUS pages (users, NAS), newest first.
    Sign-ins are not here (User Management -> Sign-in history). Secrets and raw configurations are never
    recorded."""
    page = backups_uc.audit_page(request.GET.get("limit"), paging=PageRequest.optional(request.GET))
    for r in page["rows"]:
        r["ts"] = fmt_dt(r.pop("when"))
    if request.GET.get("coverage") == "1" or "pagination" in page:
        return JsonResponse(page)
    return JsonResponse(page["rows"], safe=False)


@api(GET="viewer")
def alerts(request):
    """Current backup warnings derived from recent logs and the persisted recovery queue."""
    return JsonResponse(backups_uc.alerts())


_NOTIF_TTL = 5


def _clear_notif_cache():
    clear_notif_cache()


@api(GET="viewer")
def notifications(request):
    """Top-bar notifications centre: a short list of problems that need attention, grouped by kind with a
    count each. Backup / device problems for everyone; RADIUS problems for administrators."""
    show_radius = request.user.has_role("admin")
    key = NOTIF_KEYS[1 if show_radius else 0]
    base = None if request.GET.get("fresh") == "1" else cache.get(key)
    if base is None:
        raw = backups_uc.notifications(show_radius=show_radius)
        base = {
            "items": raw["items"],
            "offline": raw["offline"],
            "ringing": {
                "sound": raw["ringing"]["sound"],
                "rows": [{**r, "first_at": fmt_dt(r["first_at"])} for r in raw["ringing"]["rows"]],
            },
        }
        cache.set(key, base, _NOTIF_TTL)
    data = {**base, "ringing": {**base["ringing"], "can_silence": request.user.has_role("operator")}}
    # IP inventory is restricted to operators. Keep these notifications outside
    # the viewer/shared cache to avoid revealing addresses or device names.
    if request.user.has_role("operator"):
        try:
            duplicate_key="vault:ip-duplicate-notices"
            notices=None if request.GET.get("fresh")=="1" else cache.get(duplicate_key)
            if notices is None:
                notices=container.snmp().duplicate_notices()
                cache.set(duplicate_key,notices,30)
            data["items"]=rules.by_severity([*base["items"],*notices])
        except Exception:
            logging.getLogger("dbms").warning("Duplicate IP notifications could not be evaluated",exc_info=True)
    return JsonResponse(data)


@api(GET="viewer")
def verify_version(request):
    result = backups_uc.verify(request.GET.get("device", ""), request.GET.get("file", ""))
    return JsonResponse(result)


# ---------- saved versions ----------
@api(GET="viewer")
def backups(request):
    """One summary per device: version count and latest file, linked to a configured device."""
    return JsonResponse(backups_uc.overview(paging=PageRequest.optional(request.GET),
                                            query=request.GET.get("q", ""), focus=request.GET.get("focus", ""),
                                            names_only=request.GET.get("names") == "1"), safe=False)


@api(GET="viewer", DELETE="admin")
def device_backups(request, device):
    """GET: versions of a backup folder / device ([] for a device without backups). DELETE: remove them all."""
    if request.method == "DELETE":
        name, count = backups_uc.delete_device(device)
        record_audit(request, "backup.delete_device", name, f"files={count}")
        clear_notif_cache()
        return JsonResponse({"ok": True})
    return JsonResponse(backups_uc.versions(device), safe=False)


@api(GET="viewer")
def device_backup_tree(request, device_id):
    """The year/month/day backup folder tree of a configured device."""
    return JsonResponse(backups_uc.tree(device_id))


@api(GET="viewer", DELETE="admin")
def backup_file(request, device, filename):
    """GET: show a backup as text (or download it with ?download=1 for Operator+). DELETE: remove that version."""
    if request.method == "DELETE":
        backups_uc.delete_version(device, filename)
        record_audit(request, "backup.delete_file", f"{device}/{filename}", "Backup version deleted")
        clear_notif_cache()
        return JsonResponse({"ok": True})
    if request.GET.get("download"):
        if not request.user.has_role("operator"):
            raise ApiError(403, "Downloading backups requires the Operator role")
        kind, *rest = backups_uc.download(device, filename, _masked(request))
        record_audit(request, "backup.download", f"{device}/{filename}")
        if kind == "text":
            name, body = rest
            response = _text(body)
            response["Content-Disposition"] = f'attachment; filename="{name}"'
            return response
        name, body = rest
        return FileResponse(io.BytesIO(body), as_attachment=True, filename=name,
                            content_type="text/plain")
    # Viewing is a read: log it to the application log instead of writing a database row,
    # so opening a file never waits behind a running backup job's database writes.
    logging.getLogger("dbms").info("backup viewed by %s: %s/%s", getattr(request.user, "username", "?"), device, filename)
    # All portal accounts are trusted to view the original snapshot.
    # Export permissions and masking are enforced separately above.
    return _text(backups_uc.text(device, filename, False))


@api(POST="operator")
def review_change(request, change_id):
    """Changes to review: someone looked at this change (the Dashboard's Reviewed button)."""
    done = backups_uc.review_change(change_id, request.user.username)
    record_audit(request, "backup.change_reviewed", done["name"] or done["ip"], done["file"])
    _clear_notif_cache()
    return JsonResponse({"ok": True})


@api(POST="operator")
def review_all_changes(request):
    count = backups_uc.review_all_changes(request.user.username)
    record_audit(request, "backup.change_reviewed", f"{count} change(s)", "Mark all reviewed")
    _clear_notif_cache()
    return JsonResponse({"reviewed": count})


@api(POST="operator")
def config_search(request):
    """Search saved configurations with the same access and masking as reading a file."""
    if not _SEARCH_SEM.acquire(timeout=1.0):
        raise ApiError(503, "Too many config searches are running. Please try again in a moment.")
    try:
        data = backups_uc.search_configs(parse_json(request).get("q", ""), _masked(request))
    finally:
        _SEARCH_SEM.release()
    record_audit(request, "backup.config_search",
                 f"{data['matched']} device(s), {data['matched'] - data['in_newest']} only in an older version")
    return JsonResponse(data)


@api(GET="operator")
def diff(request, device):
    """Line-by-line comparison of two version paths supplied as ?a= and ?b=."""
    return _text(backups_uc.diff(device, request.GET.get("a", ""), request.GET.get("b", ""), _masked(request)))


@api(POST="admin")
def delete_all_backups(request):
    """Delete every backup of every device."""
    deleted = backups_uc.delete_all()
    record_audit(request, "backup.delete_all", "all devices", f"files={deleted}")
    clear_notif_cache()
    return JsonResponse({"deleted": deleted})


@api(POST="admin")
def delete_selected(request):
    """Delete every saved version of the chosen devices."""
    folders, deleted = backups_uc.delete_selected(parse_json(request).get("names"))
    record_audit(request, "backup.delete_selected", f"{folders} device(s)", f"files={deleted}")
    clear_notif_cache()
    return JsonResponse({"deleted": deleted})


class _LeasedArchive:
    """Hold an archive slot until the WSGI response closes its file, even on disconnect."""

    def __init__(self, file, slot):
        self._file = file
        self._slot = slot
        self._closed = False

    def __getattr__(self, name):
        return getattr(self._file, name)

    def close(self):
        if not self._closed:
            self._closed = True
            try:
                self._file.close()
            finally:
                self._slot.release()


def _archive_response(build, audit, filename):
    # Do not occupy a Waitress worker waiting for a ZIP slot; preserve workers for other pages.
    slot = _ZIP_SEM
    if not slot.acquire(blocking=False):
        raise ApiError(503, "Other backup archives are being downloaded. Please try again in a few seconds.")
    archive = None
    try:
        buf, count = build()
        archive = _LeasedArchive(buf, slot)
        audit(count)
        # FileResponse registers the file's close method. WSGI closes it on completion or abort.
        return FileResponse(archive, as_attachment=True, filename=filename, content_type="application/zip")
    except BaseException:
        if archive is None:
            slot.release()
        else:
            archive.close()
        raise


@api(POST="operator")
def download_selected(request):
    """Zip of the chosen devices' backups: newest file of each, or every version when {"all": true}."""
    data = parse_json(request)
    every, names = bool(data.get("all")), rules.names(data.get("names"))
    filename = "Selected_All_Backups.zip" if every else "Selected_Latest_Backups.zip"
    return _archive_response(
        lambda: backups_uc.zip_selected(names, every, _masked(request)),
        lambda count: record_audit(request, "backup.download_zip", f"{len(names)} device(s)",
                                   f"files={count}; all_versions={every}"),
        filename,
    )


@api(GET="operator")
def download_all(request):
    """Zip with the newest backup of every device."""
    return _archive_response(
        lambda: backups_uc.zip_all(_masked(request)),
        lambda count: record_audit(request, "backup.download_all", "all devices", f"files={count}"),
        "All_Latest_Backups.zip",
    )


# ---------- reports ----------
@api(GET="viewer")
def change_report(request):
    """What changed on every device in the last ?months=1|3|6|12, or ?from=YYYY-MM&to=YYYY-MM."""
    return JsonResponse(backups_uc.change_report(request.GET.get("months"), request.GET.get("from"),
                                                 request.GET.get("to"), can_read=request.user.has_role("operator"),
                                                 masked=_masked(request), paging=PageRequest.optional(request.GET),
                                                 query=request.GET.get("q", ""), only_changes=request.GET.get("only") == "1"))


@api(GET="viewer")
def summary_report(request):
    """Weekly (last 7 days) or monthly (last 30 days) summary PDF: devices changed, backups failed,
    configuration lines added/removed and RADIUS logins. No configuration content, so Viewers may read it;
    the names of the RADIUS users who logged in are in it for administrators only."""
    period = request.GET.get("period", "weekly")
    pdf, filename = backups_uc.summary_pdf(period, show_users=request.user.has_role("admin"))
    record_audit(request, "backup.summary_report", period)
    response = HttpResponse(pdf, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@api(GET="viewer")
def compliance_report(request):
    """CSV report of current inventory and latest backup outcome; contains no credentials/config."""
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="device_backup_compliance_{timezone.localtime():%Y%m%d_%H%M}.csv"'
    response.write("﻿")
    writer = csv.writer(response)
    writer.writerow(["Device ID", "Hostname", "IP", "Vendor/Type", "Last Status", "Last Backup Time", "Latest Log Message"])
    for row in backups_uc.compliance_rows():
        message = row["last_message"]
        writer.writerow([csv_safe(v) for v in (row["id"], row["name"], row["ip"], row["device_type"], row["last_status"],
                                               fmt_dt_ampm(row["last_run"]),
                                               message[:500] if message is not None else "No backup recorded")])
    record_audit(request, "report.compliance_export", "device inventory", "CSV compliance report exported")
    return response
