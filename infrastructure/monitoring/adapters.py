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
from infrastructure.monitoring.cache_keys import FAILS_KEY, LATEST_KEY
from infrastructure.monitoring.models import DeviceOutage, DeviceUptimeDay, PingHistory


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
        jobs = self.q.job_history(1)["jobs"]
        if not jobs:
            return None
        j = jobs[0]
        return {k: j[k] for k in ("started", "finished", "finished_at", "duration_s", "total", "done", "counts",
                                  "reason_label")}

    def last_failure_messages(self, ips):
        return self.q.last_failure_messages(ips)

    def retry_count(self):
        return len(self.q.retry_queue())

    def recent_changes(self, limit):
        return self.q.recent_changes(limit)

    def changes_to_review(self, limit):
        return self.q.changes_to_review(limit)

    def newest_good(self, ips=None):
        return self.q.newest_good_backups(ips)


class ServerHealth:
    def disk_usage(self):
        """Free space where the backups are stored (no recursive scan: cheap on every refresh)."""
        path = settings.BACKUP_DIR if settings.BACKUP_DIR.exists() else settings.DATA_DIR
        try:
            disk = shutil.disk_usage(str(path))
        except OSError:
            return None
        return disk.total, disk.used, disk.free

    def database(self):
        """Size of the application database (PostgreSQL)."""
        name = str(settings.DATABASES["default"].get("NAME", ""))
        try:
            if connection.vendor == "postgresql":
                with connection.cursor() as cur:
                    cur.execute("SELECT pg_database_size(current_database())")
                    return {"engine": "PostgreSQL", "name": name, "bytes": int(cur.fetchone()[0] or 0)}
        except Exception:
            logging.getLogger("dbms").warning("Could not read the database size", exc_info=True)
        return {"engine": connection.vendor, "name": name, "bytes": None}

    def backup_dir_exists(self):
        return settings.BACKUP_DIR.is_dir()


class PingMonitor:
    def latest(self):
        return cache.get(LATEST_KEY)

    def sweeps(self, hours):
        return list(PingHistory.objects.filter(ts__gte=timezone.now() - timedelta(hours=hours))
                    .order_by("ts").values_list("ts", "total", "up", "avg_ms"))

    def ping(self, ids):
        return services.ping_devices(ids)

    def fail_sweeps(self):
        return {int(k): n for k, n in (cache.get(FAILS_KEY) or {}).items()}

    def offline_alerts(self):
        return services.offline_notification_state()

    def maintenance_ids(self):
        from infrastructure.devices import queries as device_queries
        return device_queries.maintenance_device_ids()

    def device_uptime_days(self, device_id, since_day):
        return list(DeviceUptimeDay.objects.filter(device_id=device_id, day__gte=since_day)
                    .order_by("day")
                    .values("day", "checks", "up_checks", "rtt_sum", "rtt_count", "max_ms"))

    def device_outages(self, device_id, since_dt):
        return list(DeviceOutage.objects.filter(device_id=device_id, started_at__gte=since_dt)
                    .order_by("-started_at")
                    .values("started_at", "ended_at", "duration_s", "source", "maintenance")[:50])


class RadiusAccess:
    def summary(self, hours):
        from infrastructure.radius import selectors as radius
        try:
            return {**radius.login_summary(hours), "violations": len(radius.limit_violations(hours))}
        except DatabaseError as exc:
            raise Unavailable("The RADIUS database is not reachable.") from exc


class DjangoCache:
    def remember(self, key, seconds, compute):
        value = cache.get(key)
        if value is None:
            value = compute()
            cache.set(key, value, seconds)
        return value
