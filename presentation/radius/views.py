"""RADIUS / AAA API (administrators only). The pages are presentation/templates/radius/users.html, nas.html and audit.html.

    /api/radius/users            GET list, POST create
    /api/radius/users/<name>     PUT change level / password, DELETE
    /api/radius/users/<name>/active  POST {"active": false} deactivate, {"active": true} activate
    /api/radius/nas              GET list, POST add one or several (comma-separated IPs and names)
    /api/radius/nas/<id>         PATCH vendor / device group, DELETE (restarts FreeRADIUS)
    /api/radius/nas/<id>/secret  POST show one shared secret (audited)
    /api/radius/audit            GET period summary + recent device logins

The use cases are application/radius; this module reads the request and answers.
"""
from django.http import JsonResponse

from config import container
from domain.shared.pagination import PageRequest
from core import period as periods
from core.api import api
from core.utils import fmt_dt, parse_json
from presentation.shared.client_ip import client_ip

radius = container.radius()


def _actor(request):
    return request.user.username, client_ip(request) or None


@api(GET="admin", POST="admin")
def users(request):
    if request.method == "GET":
        return JsonResponse(radius.users_page(request.GET.get("q", ""), level=request.GET.get("level", ""),
                                              paging=PageRequest.optional(request.GET)))
    return JsonResponse(radius.create_user(*_actor(request), parse_json(request)), status=201)


@api(PUT="admin", DELETE="admin")
def user_detail(request, username):
    if request.method == "DELETE":
        radius.delete_user(*_actor(request), username)
        return JsonResponse({"ok": True})
    return JsonResponse(radius.update_user(*_actor(request), username, parse_json(request)))


@api(POST="admin")
def user_active(request, username):
    """Deactivate or activate a RADIUS user (a deactivated user cannot log in to any device); audited."""
    return JsonResponse(radius.set_active(*_actor(request), username, parse_json(request)))


@api(GET="admin", POST="admin")
def nas(request):
    if request.method == "GET":
        return JsonResponse(radius.nas_page(query=request.GET.get("q", ""), check=request.GET.get("check", ""),
                                           paging=PageRequest.optional(request.GET)))
    response = JsonResponse(radius.add_nas(*_actor(request), parse_json(request)), status=201)
    response["Cache-Control"] = "no-store, private"
    return response


@api(PATCH="admin", DELETE="admin")
def nas_detail(request, pk):
    if request.method == "PATCH":
        radius.change_nas(*_actor(request), pk, parse_json(request))
        return JsonResponse({"ok": True})
    return JsonResponse({"ok": True, "reloaded": radius.delete_nas(*_actor(request), pk)})


@api(POST="admin")
def nas_secret(request, pk):
    """Show ONE shared secret to an administrator who asked for it; the request is written to the audit log."""
    response = JsonResponse({"secret": radius.nas_secret(*_actor(request), pk)})
    response["Cache-Control"] = "no-store, private"
    return response


@api(GET="admin")
def audit(request):
    """Authentication Audit: a summary of the chosen period and every device login. The changes made
    on the RADIUS pages are shown in Activity Logs (presentation/backups/views.py audit_events)."""
    period = periods.from_request(request)
    data = radius.audit_page(q=request.GET.get("q", ""), since=period["since"], until=period["until"],
                             hours=period["hours"], result=request.GET.get("result", ""),
                             page=request.GET.get("page", 1), size=request.GET.get("size", 10),
                             anchor=request.GET.get("anchor"))
    for row in data["logins"]:
        row["ts"] = fmt_dt(row.pop("authdate"))
    return JsonResponse({**data, "period": periods.public(period)})
