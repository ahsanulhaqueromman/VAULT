"""Scheduling - HTTP layer: /api/settings (the Settings page). The use cases are application/scheduling."""
from datetime import datetime, timezone as dt_timezone

from django.http import JsonResponse

from config import container
from core.api import api
from core.utils import fmt_dt, parse_json
from presentation.shared.audit import record_audit

scheduling = container.scheduling()


@api(GET="admin", PUT="admin")
def settings_view(request):
    """GET: settings + scheduler status for the Settings page. PUT: validate and save the form."""
    if request.method == "PUT":
        data = parse_json(request)
        scheduling.save_settings(data)
        record_audit(request, "settings.update", "scheduler settings", ", ".join(sorted(str(k) for k in data)[:20]))
        return JsonResponse({"ok": True})
    page = scheduling.settings_page()
    last = page.pop("last_run")
    page["sched_last_text"] = fmt_dt(datetime.fromtimestamp(last, dt_timezone.utc)) if last > 0 else ""
    return JsonResponse(page)
