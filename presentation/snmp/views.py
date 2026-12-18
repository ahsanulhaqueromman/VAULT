"""SNMPv2c HTTP views: /api/snmp/* endpoints."""
from django.http import JsonResponse

from config import container
from core.api import ApiError, api
from core.utils import fmt_dt, parse_json
from presentation.shared.audit import record_audit
from presentation.shared.notifications import clear_notif_cache
from presentation.snmp import serializers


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
        f"port={profile.port}; default={profile.is_default}",
    )
    return JsonResponse({"ok": True, "profile": serializers.profile_json(profile)})


@api(PUT="admin", DELETE="admin")
def profile_detail(request, pk):
    """PUT: update SNMPv2c profile. DELETE: remove profile."""
    uc = container.snmp()
    if request.method == "DELETE":
        profile = uc.delete_profile(pk)
        record_audit(request, "snmp.profile.delete", profile.name, "SNMPv2c profile removed")
        return JsonResponse({"ok": True})
    data = parse_json(request)
    profile = uc.update_profile(pk, data)
    record_audit(
        request,
        "snmp.profile.update",
        profile.name,
        f"port={profile.port}; default={profile.is_default}",
    )
    return JsonResponse({"ok": True, "profile": serializers.profile_json(profile)})


@api(GET="viewer", PUT="operator")
def device_snmp(request, device_id):
    """GET: cached SNMPv2c config/snapshot for one device. PUT: update profile / override / enabled."""
    uc = container.snmp()
    if request.method == "GET":
        cfg = uc.get_device_snmp(device_id)
        default_prof = uc.default_profile()
        return JsonResponse(serializers.device_snmp_json(cfg, default_prof, uc.cpu_threshold()))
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
    return JsonResponse({"ok": True, "snmp": serializers.device_snmp_json(cfg, default_prof, uc.cpu_threshold())})


@api(POST="operator")
def device_poll(request, device_id):
    """Trigger an immediate read-only SNMPv2c inventory + uptime poll for one device."""
    uc = container.snmp()
    cfg = uc.poll_device(device_id)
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
            "snmp": serializers.device_snmp_json(cfg, default_prof, uc.cpu_threshold()),
        }
    )


@api(GET="viewer")
def device_live(request, device_id):
    """On-demand IF-MIB interfaces + LLDP/CDP neighbors. `?fresh=1` bypasses 30s cache (Operator+)."""
    fresh = request.GET.get("fresh") == "1"
    if fresh and not request.user.has_role("operator"):
        raise ApiError(403, "Refreshing live SNMP interfaces requires the Operator role")
    uc = container.snmp()
    res = uc.live_device(device_id, fresh=fresh)
    if fresh:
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
    return JsonResponse({"ok": True, **res})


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
