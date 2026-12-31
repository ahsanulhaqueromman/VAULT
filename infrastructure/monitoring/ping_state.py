"""PostgreSQL-backed ping cache. Only the fixed keys in cache_keys are stored."""
from datetime import timedelta

from django.db.models import Func, JSONField, Value
from django.utils import timezone

from infrastructure.monitoring.cache_keys import DOWN_SINCE_KEY, EVENTS_KEY, FAILS_KEY, LATEST_KEY
from infrastructure.monitoring.models import PingState
from infrastructure.shared.db_locks import advisory_xact_lock


class PingCache:
    @staticmethod
    def lock():
        # Serialize live updates with full sweeps, after network probes finish.
        return advisory_xact_lock(0x5641554C54504E47)  # VAULTPNG

    @staticmethod
    def get(key):
        return (PingState.objects.filter(pk=key, expires_at__gt=timezone.now())
                .values_list("value", flat=True).first())

    @staticmethod
    def device_state(device_id):
        # One statement sees both keys from the same sweep. Extract only this
        # device in PostgreSQL, using the numeric ID as an object key.
        field = Func("value", Value(str(device_id)), function="jsonb_extract_path", output_field=JSONField())
        rows = PingState.objects.filter(pk__in=(LATEST_KEY, DOWN_SINCE_KEY), expires_at__gt=timezone.now())
        values = dict(rows.values_list("pk", field))
        up = (values.get(LATEST_KEY) or {}).get("up")
        return up, values.get(DOWN_SINCE_KEY) if up is False else None

    @staticmethod
    def set(key, value, timeout):
        PingState.objects.update_or_create(pk=key, defaults={
            "value": value, "expires_at": timezone.now() + timedelta(seconds=timeout),
        })

    @staticmethod
    def delete(key):
        PingState.objects.filter(pk=key).delete()


ping_cache = PingCache()


def forget_device(device_id):
    """Drop the previous identity in the edit transaction, preserving TTLs and browser cursors."""
    key = str(device_id)
    with ping_cache.lock():
        for row in PingState.objects.filter(pk__in=(LATEST_KEY, FAILS_KEY, DOWN_SINCE_KEY, EVENTS_KEY)):
            if row.pk == EVENTS_KEY:
                row.value = [e for e in row.value if str(e["id"]) != key]
            elif key in row.value:
                del row.value[key]
            else:
                continue
            row.save(update_fields=["value"])
