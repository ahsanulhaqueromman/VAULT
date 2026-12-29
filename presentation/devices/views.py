"""Devices - HTTP layer (interface adapter): the /api/devices and /api/credentials endpoints.

Views only read the request, call a use case (config.container.devices()), record the audit entry and
answer. Rules live in domain/devices, actions in application/devices, storage in infrastructure/devices.
"""
import csv
import logging

from django.conf import settings
from django.http import HttpResponse, JsonResponse

from config import container
from presentation.shared.audit import record_audit
from presentation.shared.notifications import clear_notif_cache
from core.api import ApiError, actor_of, api
from core.utils import csv_safe, fmt_dt, fmt_dt_ampm, parse_json
from presentation.devices import serializers

logger = logging.getLogger("dbms")


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _alarm_rows(source, read, unavailable):
    try:
        return read()["rows"]
    except Exception:
        logger.warning("Inventory could not read %s alarms", source, exc_info=True)
        unavailable.append(source)
        return []


@api(GET="viewer", POST="operator")
def devices(request):
    """GET: all devices in IP order. ?compact=1 returns search labels, ?count_only=1 just the total.
    GET ?page=N: one page of the Device Inventory table instead, with ?size=10|50|100, ?q=, ?filter=all|online|
    offline|failed, ?sort=priority|name|ip|ping|status|when and ?dir=1|-1 -> {rows, total, page, pages, size,
    counts}. Add ?ids_only=1 for just the ids of every matching device (Retry failed).
    POST: add one device and take its first backup."""
    if request.method == "GET":
        if "page" not in request.GET:
            if request.GET.get("count_only") == "1":
                return JsonResponse({"total": container.devices().device_count()})
            if request.GET.get("compact") == "1":
                return JsonResponse(container.devices().search_directory(), safe=False)
            return JsonResponse([serializers.device_json(d) for d in container.devices().list_by_ip()], safe=False)
        g = request.GET
        want_ids_only = g.get("ids_only") == "1"
        sort_key = g.get("sort", "priority")
        snmp_health, snmp_reboots, syslog_rows = [], [], []
        unavailable = []
        if not want_ids_only:
            # Priority is computed before paging. Keep each source independent and unbounded.
            snmp_health = _alarm_rows(
                "SNMP health", lambda: container.snmp().open_health_alerts(limit=None), unavailable)
            snmp_reboots = _alarm_rows(
                "SNMP reboots", lambda: container.snmp().open_reboots(limit=None), unavailable)
            syslog_rows = _alarm_rows(
                "syslog", lambda: container.session_log().hardware_alarms(limit=None, with_names=False), unavailable)
        hw_by_id, hw_by_ip, snmp_map = serializers.problem_severity_maps(snmp_health, snmp_reboots, syslog_rows)
        data = container.devices().inventory_page(
            q=g.get("q", "")[:200],
            flt=g.get("filter", "all"),
            sort=sort_key,
            direction=_int(g.get("dir"), 1),
            page=_int(g.get("page"), 1),
            size=_int(g.get("size"), 10),
            hw_severity=hw_by_id,
            hw_ip_severity=hw_by_ip,
            ids_only=want_ids_only,
        )
        if want_ids_only:
            return JsonResponse(data)
        data.pop("found")
        if unavailable:
            data["unavailable_alarm_sources"] = unavailable
        page_rows = data["rows"]
        alarms_by_id = serializers.build_device_hw_alarms(page_rows, snmp_map, syslog_rows)
        flags = container.device_tools().flags(request.user.pk, [d.id for d in page_rows])
        serializers.tool_dates(flags.values(), "maintenance_until")
        data["rows"] = [{**serializers.device_json(d, hw_alarms=alarms_by_id.get(d.id, [])), **flags[d.id]}
                        for d in page_rows]
        return JsonResponse(data)
    data, actor = parse_json(request), actor_of(request)
    container.snmp().validate_profile_id(data.get("snmp_profile_id"))
    devices_uc = container.devices()
    with devices_uc.create_inventory(data, actor) as result:
        device = result.created[0]
        record_audit(request, "device.add", device.label, "Device created")
    job, state = devices_uc.start_save_backup(result.created, actor)
    return JsonResponse({"ok": True, "id": device.id, "device": serializers.device_json(device), "initial_backup": state, "job": job})


@api(GET="viewer", PUT="operator", DELETE="admin")
def device_detail(request, pk):
    """Read the device header, update one device or remove it while keeping its backup files."""
    if request.method == "GET":
        device = container.devices().get(pk)
        return JsonResponse({"id": device.id, "name": device.name, "ip": device.ip,
                             "device_type": device.device_type, "last_status": device.last_status,
                             "backup_enabled": device.backup_enabled})
    if request.method == "DELETE":
        device = container.devices().delete(pk)
        record_audit(request, "device.delete", device.label, "Device removed; backup files were retained")
        clear_notif_cache()
        return JsonResponse({"ok": True})
    data = parse_json(request)
    if "snmp_profile_id" in data:
        container.snmp().validate_profile_id(data.get("snmp_profile_id"))
    actor = actor_of(request)
    devices_uc = container.devices()
    device = devices_uc.update(pk, data, data.get("credential_id"), actor)
    job, state = devices_uc.start_save_backup([device], actor, edited=True)
    clear_notif_cache()
    action = "Hardware replacement" if data.get("hardware_replaced") is True else "Device updated"
    record_audit(request, "device.update", device.label, f"{action}, backup {state}; backups {'enabled' if device.backup_enabled else 'paused'}")
    return JsonResponse({"ok": True, "backup": state, "job": job})


@api(POST="operator")
def backup_enabled(request, pk):
    """Pause or resume configuration collection, independent of SNMP settings."""
    devices_uc, actor = container.devices(), actor_of(request)
    data = parse_json(request)
    if "enabled" not in data:
        raise ApiError(400, "Choose whether configuration backups are enabled")
    device, changed = devices_uc.set_backup_enabled(pk, data["enabled"])
    state = "not_needed" if device.backup_enabled else "paused"
    job = None
    if changed:
        action = "enabled" if device.backup_enabled else "paused"
        record_audit(request, "device.backup_" + action, device.label, f"Configuration backups {action}")
        if device.backup_enabled:
            job, state = devices_uc.start_save_backup([device], actor, edited=True)
        clear_notif_cache()
    return JsonResponse({"ok": True, "backup_enabled": device.backup_enabled, "backup": state, "job": job})


@api(POST="admin")
def bulk_delete(request):
    """Delete the given device ids (or all devices when all=true). Backup files stay on disk."""
    data = parse_json(request)
    delete_all = data.get("all") is True
    raw_ids = data.get("ids")
    if delete_all:
        ids = []
    else:
        if not isinstance(raw_ids, list) or not raw_ids or any(
            not isinstance(i, int) or isinstance(i, bool) or not 1 <= i <= (1 << 63) - 1 for i in raw_ids
        ):
            raise ApiError(400, "Provide a list of device IDs or set all=true")
        ids = raw_ids
    deleted = container.devices().delete_many(ids, delete_all=delete_all)
    record_audit(request, "device.bulk_delete", "device inventory", f"deleted={deleted}; all={delete_all}")
    clear_notif_cache()
    return JsonResponse({"deleted": deleted})


@api(POST="operator")
def import_devices(request):
    """Paste one IP per line (optionally 'ip name') and apply shared settings."""
    data, actor = parse_json(request), actor_of(request)
    container.snmp().validate_profile_id(data.get("snmp_profile_id"))
    raw_lines = data.get("lines", "")
    if not isinstance(raw_lines, str):
        raise ApiError(400, "lines must be text")
    data = {k: v for k, v in data.items() if k != "ip"}           # the addresses come from "lines"
    devices_uc = container.devices()
    with devices_uc.create_inventory(data, actor, lines=raw_lines) as result:
        created, skipped = result.created, len(result.skipped)
        for device in created:
            record_audit(request, "device.add", device.label, "Device created by bulk import")
        record_audit(request, "device.bulk_import", "device inventory", f"added={len(created)}; skipped={skipped}")
    job, state = devices_uc.start_save_backup(created, actor)
    return JsonResponse({"added": len(created), "skipped": skipped, "skipped_detail": result.skipped[:50],
                         "added_ips": [d.ip for d in created][:50], "initial_backup": state, "job": job})


@api(GET="viewer")
def export_inventory(request):
    """Download a safe inventory CSV. Secret fields are deliberately never exported."""
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = 'attachment; filename="dbms-device-inventory.csv"'
    response.write("﻿")  # Excel-friendly UTF-8 BOM
    writer = csv.writer(response)
    writer.writerow(["Name", "IP / Hostname", "Vendor / Type", "SSH Port", "Username",
                     "Backup Status", "Last Backup", "Custom Command"])
    for d in container.devices().list_by_id():
        writer.writerow([csv_safe(v) for v in (d.name, d.ip, d.device_type, d.port, d.username,
                                               d.last_status, fmt_dt_ampm(d.last_run), d.command)])
    return response


@api(GET="admin")
def credentials(request):
    """List saved credential profile metadata (passwords are not included). Admin only: only an administrator
    can reuse a saved login (see domain.devices.rules.check_saved_login)."""
    groups = container.devices().credential_groups()
    response = JsonResponse([serializers.credential_group_json(g) for g in groups], safe=False)
    response["Cache-Control"] = "no-store, private"
    return response


@api(POST="admin")
def credential_password(request):
    """Reveal one saved password only to an authenticated administrator after CSRF-protected selection."""
    if not settings.REVEAL_SAVED_PASSWORDS:
        raise ApiError(403, "Revealing saved passwords is turned off on this server")
    login, password = container.devices().reveal_password(parse_json(request).get("credential_id"))
    record_audit(request, "credential.reveal", f"profile {login.credential_id}",
                 "Saved password revealed to an authenticated administrator after explicit selection")
    response = JsonResponse({"password": password})
    response["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response["Pragma"] = "no-cache"
    response["Expires"] = "0"
    return response


@api(POST="operator")
def apply_credentials(request):
    """Set one username and password on several devices at once."""
    data = parse_json(request)
    raw_ids = data.get("ids")
    if not isinstance(raw_ids, list):
        raise ApiError(400, "ids must be a list of device IDs")
    ids = [i for i in raw_ids if isinstance(i, int) and not isinstance(i, bool) and 1 <= i <= (1 << 63) - 1]
    raw_user, raw_pass = data.get("username"), data.get("password")
    if raw_user is not None and not isinstance(raw_user, str):
        raise ApiError(400, "Username must be text")
    if raw_pass is not None and not isinstance(raw_pass, str):
        raise ApiError(400, "Password must be text")
    updated, username = container.devices().apply_login(ids, (raw_user or "").strip(),
                                                        raw_pass or "", data.get("credential_id"),
                                                        actor_of(request))
    record_audit(request, "credentials.apply", f"{updated} device(s)", f"username={username}")
    return JsonResponse({"updated": updated})


@api(GET="viewer")
def device_tools(request):
    data = container.device_tools().overview(request.user.pk)
    serializers.tool_dates(data["pins"], "last_run", "maintenance_until")
    serializers.tool_dates(data["maintenance"], "last_run", "maintenance_until")
    serializers.tool_dates(data["replacements"], "at")
    return JsonResponse(data)


@api(GET="viewer")
def search_ports(request):
    data = container.device_tools().search_ports(request.GET.get("q", ""), _int(request.GET.get("offset"), 0))
    serializers.tool_dates(data["rows"], "polled_at", "rx_at")
    return JsonResponse(data)


@api(POST="viewer")
def pin_device(request, pk):
    container.device_tools().pin(request.user.pk, pk, parse_json(request).get("enabled"))
    return JsonResponse({"ok": True})


@api(POST="operator")
def maintenance(request, pk):
    minutes = parse_json(request).get("minutes")
    until = container.device_tools().maintenance(pk, minutes)
    record_audit(request, "device.maintenance", f"device #{pk}", f"{minutes} minutes" if until else "Ended")
    clear_notif_cache()
    return JsonResponse({"maintenance_until": fmt_dt(until)})


@api(POST="operator")
def acknowledge_replacement(request, pk, event_id):
    container.device_tools().acknowledge(pk, event_id)
    record_audit(request, "device.replacement", f"device #{pk}", f"Acknowledged replacement #{event_id}")
    clear_notif_cache()
    return JsonResponse({"ok": True})
