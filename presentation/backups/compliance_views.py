"""Compliance - HTTP layer: /api/compliance (the check) and /api/compliance/rules (administrators manage them).

The use cases are application/backups/compliance.py (reached through config/container.py); this module reads the
request, records who changed a rule (presentation/shared/audit.py), turns datetimes into text and answers.
"""
from django.http import JsonResponse

from config import container
from core.api import api
from core.utils import fmt_dt, parse_json
from presentation.shared.audit import record_audit

compliance_uc = container.compliance()


def _rule(r):
    return {**r, "updated_at": fmt_dt(r["updated_at"])}


def _what(r):
    return f'{"Must have" if r["kind"] == "must" else "Must not have"}: {r["text"]}' + \
        (f' (if {r["applies_if"]})' if r["applies_if"] else "")


@api(GET="operator")
def check(request):
    """Every enabled rule on the newest saved configuration of every device. Evidence lines are masked for
    everyone but administrators."""
    data = compliance_uc.check(masked=not request.user.has_role("admin"))
    data["checked_at"] = fmt_dt(data["checked_at"])
    data["rules"] = [_rule(r) for r in data["rules"]]
    return JsonResponse(data)


@api(GET="operator", POST="admin")
def rules(request):
    if request.method == "GET":
        return JsonResponse([_rule(r) for r in compliance_uc.rules()], safe=False)
    rule = compliance_uc.add(parse_json(request), request.user.username)
    record_audit(request, "compliance.rule_add", rule["name"], _what(rule))
    return JsonResponse(_rule(rule), status=201)


@api(PUT="admin", DELETE="admin")
def rule_detail(request, rule_id):
    if request.method == "DELETE":
        rule = compliance_uc.delete(rule_id)
        record_audit(request, "compliance.rule_delete", rule["name"], _what(rule))
        return JsonResponse({"deleted": rule_id})
    rule = compliance_uc.update(rule_id, parse_json(request), request.user.username)
    record_audit(request, "compliance.rule_update", rule["name"],
                 _what(rule) + ("" if rule["enabled"] else "; turned off"))
    return JsonResponse(_rule(rule))


@api(GET="admin")
def examples(request):
    return JsonResponse(compliance_uc.examples(), safe=False)


@api(POST="admin")
def add_example(request, index):
    rule = compliance_uc.add_example(index, request.user.username)
    if rule:
        record_audit(request, "compliance.rule_add", rule["name"], _what(rule) + "; from the examples")
    return JsonResponse(_rule(rule) if rule else {"added": False}, status=201 if rule else 200)
