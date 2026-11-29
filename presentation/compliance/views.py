"""Compliance API: rules (administrators), results and drift (operators), golden baselines (administrators)."""
from dataclasses import asdict

from django.http import JsonResponse

from config.container import compliance
from core.api import ApiError, actor_of, api
from core.utils import parse_json
from data_access.backups.audit_log import record_audit


def _rule_json(rule):
    data = asdict(rule)
    data["device_types"] = list(rule.device_types)
    return data


@api(GET="operator")
def overview(request):
    """Every device: newest check, failed rules, drift from its baseline."""
    return JsonResponse(compliance().overview(actor_of(request)))


@api(POST="operator")
def check_all(request):
    """Check every device again, in the background."""
    if not compliance().start_check_all():
        raise ApiError(409, "A compliance check is already running")
    record_audit(request, "compliance.check_all", "all devices")
    return JsonResponse({"started": True})


@api(POST="operator")
def check_device(request, device_id):
    result = compliance().check_device(device_id)
    if result is None:
        raise ApiError(404, "This device has no saved configuration yet")
    return JsonResponse({"status": result.status, "failed": len(result.failed)})


@api(GET="operator", POST="admin")
def rules(request):
    if request.method == "POST":
        data = parse_json(request)
        if data.get("recommended"):
            added = compliance().add_recommended()
            record_audit(request, "compliance.rules_recommended", "rules", f"added={added}")
            return JsonResponse({"added": added})
        rule = compliance().add_rule(data)
        record_audit(request, "compliance.rule_add", rule.name, rule.pattern)
        return JsonResponse(_rule_json(rule), status=201)
    return JsonResponse([_rule_json(r) for r in compliance().list_rules()], safe=False)


@api(PUT="admin", DELETE="admin")
def rule_detail(request, rule_id):
    if request.method == "DELETE":
        rule = compliance().delete_rule(rule_id)
        record_audit(request, "compliance.rule_delete", rule.name)
        return JsonResponse({"ok": True})
    rule = compliance().update_rule(rule_id, parse_json(request))
    record_audit(request, "compliance.rule_update", rule.name, rule.pattern)
    return JsonResponse(_rule_json(rule))


@api(GET="operator", POST="admin", DELETE="admin")
def baseline(request, device_id):
    """GET: drift from the approved version. POST {filename?, note?}: approve a version (default newest).
    DELETE: forget the baseline."""
    if request.method == "POST":
        data = parse_json(request)
        b = compliance().approve_baseline(device_id, str(data.get("filename") or ""), actor_of(request),
                                          data.get("note", ""))
        record_audit(request, "compliance.baseline_set", f"device {device_id}", b.filename)
        return JsonResponse({"filename": b.filename, "approved_by": b.approved_by, "approved_at": b.approved_at})
    if request.method == "DELETE":
        compliance().clear_baseline(device_id)
        record_audit(request, "compliance.baseline_clear", f"device {device_id}")
        return JsonResponse({"ok": True})
    return JsonResponse(compliance().drift(device_id, actor_of(request)))
