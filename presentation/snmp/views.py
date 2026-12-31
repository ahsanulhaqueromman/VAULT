"""SNMPv2c & SNMPv3 HTTP views: /api/snmp/* endpoints."""
import threading

from django.core.cache import cache
from django.http import JsonResponse

from config import container
from core.api import api
from core.utils import fmt_dt, parse_json
from domain.racks.rules import MAX_ITEM_PORTS
from domain.shared.errors import ValidationError
from presentation.shared.audit import record_audit
from presentation.shared.notifications import clear_notif_cache
from presentation.snmp import serializers


_MANUAL_POLL_LIMIT = 3
_POLL_COOLDOWN_SECONDS = 10
_active_polls = set()
_poll_lock = threading.Lock()


def _busy():
    response = JsonResponse({"error": "SNMP poll busy or recently completed. Retry in 10 seconds."}, status=429)
    response["Retry-After"] = str(_POLL_COOLDOWN_SECONDS)
    return response


@api(POST="operator")
def ip_search(request):
    data = parse_json(request)
    report = container.snmp().search_ips(query=data.get("q"), page=data.get("page", 1),
                                         size=data.get("size", 10), suggest=data.get("suggest", False), kind=data.get("kind", "all"),
                                         direction=data.get("direction","asc"), include_config=data.get("include_config", False),
                                         destinations_only=data.get("destinations_only", False))
    return JsonResponse(report, headers={"Cache-Control": "private, no-store"})


@api(GET="operator")
def duplicate_counts(request):
    return JsonResponse(container.snmp().duplicate_counts(), headers={"Cache-Control": "private, no-store"})


@api(GET="operator", POST="operator")
def duplicate_ips(request):
    if request.method == "POST":
        data = parse_json(request)
        rule = container.snmp().change_duplicate_ignore(data)
        record_audit(request, "snmp.duplicate." + data["action"], rule["address"],
                     f"context={rule['context']!r} devices={rule['devices']}")
        clear_notif_cache()
        return JsonResponse({"ok": True}, headers={"Cache-Control": "private, no-store"})
    report = container.snmp().duplicate_ips(query=request.GET.get("q", ""), tier=request.GET.get("tier", "all"),
                                            page=request.GET.get("page", 1), group=request.GET.get("group"), subnet=request.GET.get("subnet", ""), size=request.GET.get("size", 10))
    return JsonResponse(report, headers={"Cache-Control": "private, no-store"})


@api(GET="operator", POST="operator")
def ip_refresh(request):
    """Queue a shared freshness refresh or read its progress; never poll in HTTP."""
    refresh = container.ip_refresh()
    result = refresh.request() if request.method == "POST" else refresh.status()
    return JsonResponse(result, headers={"Cache-Control": "private, no-store"})


@api(GET="operator")
def missing_ip_devices(request):
    """Read-only inventory and per-family coverage from the last poll."""
    data = container.snmp().missing_ip_devices(page=request.GET.get("page", 1), size=request.GET.get("size", 10),
                                               scope=request.GET.get("scope", "missing"))
    return JsonResponse(data,headers={"Cache-Control":"private, no-store"})


@api(GET="viewer")
def unpolled_devices(request):
    """Subsequent pages of the dashboard list. Never initiates a poll."""
    try:
        page, size = int(request.GET.get("page", 1)), int(request.GET.get("size", 10))
    except ValueError:
        page, size = 1, 10
    return JsonResponse(container.snmp().unpolled_devices(page, size))


@api(GET="operator", POST="admin")
def profiles(request):
    """GET: list SNMPv2c profile metadata (no community strings). POST: create profile."""
    uc = container.snmp()
    if request.method == "GET":
        resp = JsonResponse([serializers.profile_json(p) for p in uc.list_profiles()], safe=False)
        resp["Cache-Control"] = "no-store, private"
        return resp
    data = parse_json(request)
    profile = uc.create_profile(data)
    record_audit(
        request,
        "snmp.profile.add",
        profile.name,
        f"version={profile.version}; port={profile.port}; default={profile.is_default}" + (f"; sec={profile.sec_level}" if profile.version == "v3" else ""),
    )
    return JsonResponse({"ok": True, "profile": serializers.profile_json(profile)})


@api(PUT="admin", DELETE="admin")
def profile_detail(request, pk):
    """PUT: update SNMPv2c profile. DELETE: remove profile."""
    uc = container.snmp()
    if request.method == "DELETE":
        profile = uc.delete_profile(pk)
        record_audit(request, "snmp.profile.delete", profile.name, "SNMP profile removed")
        return JsonResponse({"ok": True})
    data = parse_json(request)
    profile = uc.update_profile(pk, data)
    record_audit(
        request,
        "snmp.profile.update",
        profile.name,
        f"version={profile.version}; port={profile.port}; default={profile.is_default}" + (f"; sec={profile.sec_level}" if profile.version == "v3" else ""),
    )
    return JsonResponse({"ok": True, "profile": serializers.profile_json(profile)})


def _device_readings(cfg, default_prof, threshold):
    data = serializers.device_snmp_json(cfg, default_prof, threshold)
    outage = container.monitoring().device_outage(
        cfg.device_id, snmp_failed=cfg.enabled and cfg.last_status == "FAILED",
        failed_since=cfg.failed_since,
    )
    if outage:
        outage["since"] = fmt_dt(outage["since"])
    data["outage"] = outage
    return data


@api(GET="viewer", PUT="operator")
def device_snmp(request, device_id):
    """GET: cached SNMPv2c config/snapshot for one device. PUT: update profile / override / enabled."""
    uc = container.snmp()
    if request.method == "GET":
        cfg = uc.get_device_snmp(device_id)
        default_prof = uc.default_profile()
        return JsonResponse(_device_readings(cfg, default_prof, uc.cpu_threshold()),
                            headers={"Cache-Control": "private, no-store"})
    data = parse_json(request)
    cfg = uc.update_device_snmp(device_id, data)
    default_prof = uc.default_profile()
    record_audit(
        request,
        "snmp.device.update",
        f"device #{device_id}",
        f"enabled={cfg.enabled}; profile={cfg.profile_name or 'default'}; override={cfg.has_override}",
    )
    clear_notif_cache()
    return JsonResponse({"ok": True, "snmp": _device_readings(cfg, default_prof, uc.cpu_threshold())})


@api(POST="operator")
def device_poll(request, device_id):
    """Trigger an immediate read-only SNMPv2c inventory + uptime poll for one device."""
    # Bound manual inventory reads separately from periodic sweeps and cached live reads.
    key = f"snmp:manual-poll:{device_id}"
    with _poll_lock:
        if device_id in _active_polls or len(_active_polls) >= _MANUAL_POLL_LIMIT:
            return _busy()
        _active_polls.add(device_id)
    try:
        if not cache.add(key, True, timeout=_POLL_COOLDOWN_SECONDS):
            return _busy()
        uc = container.snmp()
        cfg = uc.poll_device(device_id)
        cache.set(key, True, timeout=_POLL_COOLDOWN_SECONDS)
    finally:
        with _poll_lock:
            _active_polls.discard(device_id)
    default_prof = uc.default_profile()
    record_audit(
        request,
        "snmp.device.poll",
        f"device #{device_id}",
        f"status={cfg.last_status}" + (f"; model={cfg.model_name}" if cfg.model_name else ""),
    )
    clear_notif_cache()
    return JsonResponse(
        {
            "ok": cfg.last_status == "OK",
            "error": cfg.last_error,
            "snmp": _device_readings(cfg, default_prof, uc.cpu_threshold()),
        }
    )


@api(GET="viewer")
def device_live(request, device_id):
    """On-demand IF-MIB interfaces and optical power. `?fresh=1` bypasses 30s cache (10s per-device cooldown)."""
    fresh = request.GET.get("fresh") == "1"
    uc = container.snmp()
    if "snapshot" in request.GET and request.GET.get("paged") != "1":
        raise ValidationError("SNMP snapshot token requires paged mode")
    if request.GET.get("paged") == "1":
        res = uc.live_device_page(
            device_id, owner_id=request.user.pk, snapshot=request.GET.get("snapshot"), fresh=fresh,
            prefer_cached=request.GET.get("prefer_cached") == "1",
            neighbor_page=request.GET.get("neighbor_page", 1),
            page=request.GET.get("page",1), size=request.GET.get("size",10), filter_key=request.GET.get("filter","all"),
            query=request.GET.get("q",""), sort=request.GET.get("sort",""), direction=request.GET.get("dir","asc"),
        )
        if fresh and not res["cached"]:
            record_audit(request,"snmp.device.live",f"device #{device_id}",
                         f"interfaces={res['counts']['all']}; paged snapshot")
        response = {k:v for k,v in res.items() if k not in ("rows","polled_at","neighbors")}
        response["neighbors"] = [serializers.neighbor_json(row) for row in res["neighbors"]]
        response["polled_at"] = fmt_dt(res["polled_at"])
        response["interfaces"] = [{**serializers.interface_json(x["row"]),"depth":x["depth"],"context":x["context"]}
                                  for x in res["rows"]]
        result = JsonResponse(response)
        result["Cache-Control"] = "no-store"
        return result
    res = uc.live_device(device_id, fresh=fresh)
    if fresh and not res.get("cached"):
        record_audit(
            request,
            "snmp.device.live",
            f"device #{device_id}",
            f"interfaces={len(res['interfaces'])}; neighbors={len(res['neighbors'])}",
        )
    return JsonResponse(
        {
            "polled_at": fmt_dt(res["polled_at"]),
            "cached": bool(res.get("cached")),
            "port_count": res["port_count"],
            "ports_up": res["ports_up"],
            **{key: res[key] for key in ("ports_down", "ports_other") if key in res},
            "interfaces": [serializers.interface_json(r) for r in res["interfaces"]],
            "neighbors": [serializers.neighbor_json(r) for r in res["neighbors"]],
        }
    )


@api(POST="operator")
def sync_rack(request, device_id):
    """Push SNMP-discovered model, serial number and port count to Rack Diagram items linked to this device."""
    uc = container.snmp()
    res = uc.sync_device_to_rack(device_id)
    record_audit(
        request,
        "snmp.device.sync_rack",
        f"device #{device_id}",
        f"updated={res['updated']}; model={res['model_name']}; ports={res['port_count']}",
    )
    return JsonResponse({"ok": True, **res, "rack_port_limit": MAX_ITEM_PORTS})


@api(POST="operator")
def acknowledge_reboot(request, device_id):
    """Acknowledge an open SNMP unexpected-reboot alert for one device."""
    dev = container.snmp().acknowledge_reboot(device_id)
    record_audit(request, "snmp.reboot.acknowledge", dev.label, "Unexpected reboot alert acknowledged")
    clear_notif_cache()
    return JsonResponse({"ok": True})


@api(POST="operator")
def acknowledge_all_reboots(request):
    """Acknowledge every open SNMP unexpected-reboot alert."""
    count = container.snmp().acknowledge_all_reboots()
    record_audit(request, "snmp.reboot.acknowledge_all", "SNMP reboots", f"acknowledged={count}")
    clear_notif_cache()
    return JsonResponse({"ok": True, "acknowledged": count})
