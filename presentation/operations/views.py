"""Operations API: bulk show-command runs (operators) and device health (viewers read, operators poll)."""
from django.http import JsonResponse

from config.container import operations
from core.api import ApiError, actor_of, api
from core.utils import parse_json
from data_access.backups.audit_log import record_audit


@api(GET="operator", POST="operator")
def runs(request):
    """GET: recent runs. POST {"ids": [...], "commands": "show version\\n..."}: start a run."""
    if request.method == "POST":
        data = parse_json(request)
        job_id = operations().start_show(data.get("ids") or [], data.get("commands", ""), actor_of(request))
        record_audit(request, "operations.show_run", f"{len(data.get('ids') or [])} device(s)",
                     "; ".join(str(data.get("commands", "")).splitlines())[:500])
        return JsonResponse({"id": job_id}, status=201)
    return JsonResponse(operations().recent_jobs(), safe=False)


@api(GET="operator")
def run_detail(request, job_id):
    return JsonResponse(operations().job(job_id, actor_of(request)))


@api(GET="viewer", POST="operator")
def device_health(request):
    """GET: CPU and power supplies of every device. POST {"ids": [...]?}: read them now (default all)."""
    if request.method == "POST":
        ids = parse_json(request).get("ids") or None
        if not operations().start_health_poll(ids):
            raise ApiError(409, "A health check is already running")
        record_audit(request, "operations.health_poll", f"{len(ids)} device(s)" if ids else "all devices")
        return JsonResponse({"started": True})
    return JsonResponse(operations().health_overview())
