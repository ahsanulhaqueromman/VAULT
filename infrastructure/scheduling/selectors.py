"""Scheduling - read layer for the backup engine and the other features: stored settings, the retry queue and
the retention cutoff. The rules are in domain/scheduling/rules.py; the Settings page goes through
application/scheduling/use_cases.py. Selectors only read.
"""
import json

from django.conf import settings
from django.utils import timezone

from domain.scheduling import rules
from domain.scheduling.rules import DEFAULTS
from infrastructure.scheduling.models import AppSetting

# Internal runtime keys must have defaults too. They are stored in AppSetting but are
# intentionally not exposed as editable form fields.
RUNTIME_DEFAULTS = {
    "pending_backup_device_ids": "[]",
    "pending_retry_after": "0",
    "queued_backup_device_ids": "[]",
    "initial_backup_pending": "0",
    "backup_job_heartbeat": "",
    "backup_job_cancel": "",
    "backup_job_interrupt": "",
}
RETRY_INFO_KEY = "retry_info"


def retention_months():
    """Settings > "Keep logs and backup files for", in months; 0 = Forever (delete nothing)."""
    return rules.retention_months(get_setting("log_retention_months"))


def retention_cutoff(now=None):
    """Everything older than this is deleted by the daily clean-up: Activity Logs, saved configuration files
    (the newest of each device stays), Session Log, accepted RADIUS logins and the audit trail. None = Forever."""
    return rules.retention_cutoff(retention_months(), now or timezone.now())


def get_setting(key):
    """Value of one setting from the database, or its default."""
    row = AppSetting.objects.filter(key=key).first()
    if row:
        return row.value
    if key == "workers":
        return str(settings.WORKERS)
    if key in DEFAULTS:
        return str(DEFAULTS[key])
    # Unknown/missing internal settings should never crash the scheduler or import API.
    return RUNTIME_DEFAULTS.get(key, "")


def get_json_list(key):
    """A list kept as JSON in one setting; missing or damaged data gives []."""
    try:
        value = json.loads(get_setting(key) or "[]")
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def get_json_dict(key):
    """A dict kept as JSON in one setting; missing or damaged data gives {}."""
    try:
        value = json.loads(get_setting(key) or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def get_id_list(key):
    """Device ids kept as a JSON list in one setting."""
    return [int(v) for v in get_json_list(key) if str(v).isdigit()]


def retry_info():
    try:
        value = json.loads(get_setting(RETRY_INFO_KEY) or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def all_settings():
    stored = dict(AppSetting.objects.filter(key__in=DEFAULTS.keys()).values_list("key", "value"))
    return {key: stored.get(key, default) for key, default in DEFAULTS.items()}
