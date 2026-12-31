"""Monitoring - the ports of domain/monitoring/ports.py: backup numbers, server health, the ping monitor, the
RADIUS login summary and the Django cache. The ping itself (fping / ping) is services.py."""
import logging
import shutil
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.db import Error as DatabaseError
from django.db import connection
from django.utils import timezone

from domain.shared.errors import Unavailable
from infrastructure.monitoring import services
from infrastructure.monitoring.cache_keys import DOWN_SINCE_KEY, FAILS_KEY, LATEST_KEY
from infrastructure.monitoring.models import PingHistory
from infrastructure.monitoring.ping_state import ping_cache


class DjangoBackupStats:
    def __init__(self):
        from infrastructure.backups import backup_jobs, selectors   # imported late: backups import monitoring
        self.jobs, self.q = backup_jobs, selectors

    def results_per_day(self, days):
        return self.q.results_per_day(days)

    def job_is_running(self):
        return self.q.job_is_running()

    def close_stale_jobs(self):
        self.jobs.close_stale_jobs()

    def last_job(self):
        jobs = self.q.job_rows(1)
        if not jobs:
            return None
        j = jobs[0]
        return {k: j[k] for k in ("started", "finished", "finished_at", "duration_s", "total", "done", "counts", "unattempted",
                                  "reason_label")}

    def last_failure_messages(self, ips):
        return self.q.last_failure_messages(ips)

    def retry_count(self):
        return self.q.retry_count()

    def recent_changes(self, limit):
        return self.q.recent_changes(limit)

    def changes_to_review(self, limit):
        return self.q.changes_to_review(limit)

    def recovery_points(self):
        return self.q.recovery_points()

    def newest_good(self, ips=None):
        return self.q.newest_good_backups(ips)


class ServerHealth:
    def disk_usage(self):
        """Free space where the backups are stored (cached 60s to avoid per-tab stat churn)."""
        hit = cache.get("dash-disk-usage")
        if hit is not None:
            return hit
        path = settings.BACKUP_DIR if settings.BACKUP_DIR.exists() else settings.DATA_DIR
        try:
            disk = shutil.disk_usage(str(path))
        except OSError:
            return None
        result = (disk.total, disk.used, disk.free)
        cache.set("dash-disk-usage", result, 60)
        return result

    def database(self):
        """Size of the application database (PostgreSQL), cached 60s."""
        hit = cache.get("dash-db-size")
        if hit is not None:
            return hit
        name = str(settings.DATABASES["default"].get("NAME", ""))
        try:
            if connection.vendor == "postgresql":
                with connection.cursor() as cur:
                    cur.execute("SELECT pg_database_size(current_database())")
                    result = {"engine": "PostgreSQL", "name": name, "bytes": int(cur.fetchone()[0] or 0)}
                    cache.set("dash-db-size", result, 60)
                    return result
        except Exception:
            logging.getLogger("dbms").warning("Could not read the database size", exc_info=True)
        return {"engine": connection.vendor, "name": name, "bytes": None}

    def backup_dir_exists(self):
        return settings.BACKUP_DIR.is_dir()


class PingMonitor:
    def device_state(self, device_id):
        return ping_cache.device_state(device_id)

    def latest(self):
        return ping_cache.get(LATEST_KEY)

    def sweeps(self, hours):
        return list(PingHistory.objects.filter(ts__gte=timezone.now() - timedelta(hours=hours))
                    .order_by("ts").values_list("ts", "total", "up", "avg_ms"))

    def ping(self, ids):
        return services.ping_devices(ids)

    def fail_sweeps(self):
        return {int(k): n for k, n in (ping_cache.get(FAILS_KEY) or {}).items()}

    def down_since(self):
        return {int(k): ts for k, ts in (ping_cache.get(DOWN_SINCE_KEY) or {}).items()}

    def offline_alerts(self):
        return services.offline_notification_state()


class RadiusAccess:
    def summary(self, hours):
        from infrastructure.radius import selectors as radius
        try:
            summary = radius.login_summary(hours)
            status, rows = radius.limit_diagnostic(hours)
            return {**summary, "violations": len(rows) if status == "checked" else None}
        except DatabaseError as exc:
            raise Unavailable("The RADIUS database is not reachable.") from exc


class DjangoCache:
    def remember(self, key, seconds, compute):
        value = cache.get(key)
        if value is None:
            value = compute()
            cache.set(key, value, seconds)
        return value
