from django.http import JsonResponse

from config import container
from presentation.shared.audit import record_audit
from core.api import api
from core.utils import parse_json

services = container.scheduling_services()
selectors = container.scheduling_queries()


@api(GET="admin", PUT="admin")
def settings_view(request):
    """GET: settings + scheduler status for the Settings page. PUT: validate and save the form."""
    if request.method == "PUT":
        data = parse_json(request)
        services.save_settings(data)
        record_audit(request, "settings.update", "scheduler settings", ", ".join(sorted(str(k) for k in data)[:20]))
        return JsonResponse({"ok": True})
    job_running = container.backup_jobs().job_running
    values = selectors.all_settings()
    values.update(sched_last_text=selectors.last_run_text(values),
                  next_run=selectors.next_scheduled_run(values), running=job_running())
    return JsonResponse(values)
