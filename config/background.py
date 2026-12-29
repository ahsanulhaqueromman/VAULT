"""
Background threads: the backup scheduler and the ping monitor.

They run inside the process started by `python manage.py serve` (or alone with `manage.py run_background`
when the web server is gunicorn/uwsgi). Backup job progress lives in the database, so several
processes can safely share it.
"""
import logging
import sys
import threading
import time

from django.conf import settings
from django.db import connections

logger = logging.getLogger("dbms")
_START_LOCK = threading.Lock()
_STOP_EVENT = threading.Event()
_started = False


def stop_background():
    """Signal all background loops to exit cleanly."""
    _STOP_EVENT.set()


def graceful_shutdown(timeout_s=8.0):
    """Stop periodic loops and signal any active backup job to flush & exit before process teardown."""
    stop_background()
    try:
        from infrastructure.backups.backup_jobs import cancel_job
        from infrastructure.backups.models import BackupJob

        job_id = cancel_job()
        if job_id:
            deadline = time.monotonic() + max(0.5, float(timeout_s))
            while time.monotonic() < deadline:
                if not BackupJob.objects.filter(pk=job_id, finished=False).exists():
                    break
                time.sleep(0.5)
    except Exception:
        logger.warning("Graceful backup-job shutdown encountered an error", exc_info=True)
    finally:
        try:
            from config import container
            container.audit().flush_blocked(force=True)
        except Exception:
            logger.warning("Could not flush blocked-login audit on shutdown", exc_info=True)
        try:
            connections.close_all()
        except Exception:
            pass


def _run_forever(name, func, interval, first_delay):
    def loop():
        if _STOP_EVENT.wait(first_delay):
            return
        while not _STOP_EVENT.is_set() and not sys.is_finalizing():
            try:
                func()
            except Exception:
                # Interpreter shutdown can begin while daemon background threads are alive.
                # Avoid noisy shutdown tracebacks; log normal runtime failures as before.
                if not sys.is_finalizing():
                    logger.exception("%s error", name)
            finally:
                try:
                    connections.close_all()          # each thread closes its own database connections
                except Exception:
                    pass
            if sys.is_finalizing():
                break
            _STOP_EVENT.wait(interval)
    threading.Thread(target=loop, name=name, daemon=True).start()


def _run_index_worker(name, func, first_delay):
    """Move a backlog in short bounded bursts; idle without busy looping."""
    def loop():
        if _STOP_EVENT.wait(first_delay):return
        while not _STOP_EVENT.is_set() and not sys.is_finalizing():
            delay=60
            try:
                result=func()
                if result.get("state")=="building" or result.get("port_pending"):delay=5
            except Exception:
                if not sys.is_finalizing():
                    logger.exception("%s error",name)
            finally:
                try:connections.close_all()
                except Exception:pass
            if _STOP_EVENT.wait(delay):break
    threading.Thread(target=loop,name=name,daemon=True).start()


def _warm_backup_index():
    """Read every device's backup folder once, right after start, so the first visit to the Backups page
    does not wait for it (20,000 device folders take a while to list)."""
    from infrastructure.backups.services import warm_backup_index
    try:
        if _STOP_EVENT.wait(5):
            return
        warm_backup_index()
    except Exception:
        logger.warning("Could not pre-load the backup index", exc_info=True)
    finally:
        try:
            connections.close_all()
        except Exception:
            pass


def _clear_expired_sessions():
    """Delete expired sign-in sessions (django_session). Django never removes them by itself; one row is left
    behind by every sign-in that ends by closing the browser or by the idle timeout."""
    from importlib import import_module
    import_module(settings.SESSION_ENGINE).SessionStore.clear_expired()


def start_background():
    """Start the scheduler (checks every 30 s) and continuous full-inventory ping monitor. Safe twice."""
    global _started
    with _START_LOCK:
        if _started:
            return
        _started = True
    # background.py is the composition root of the periodic work: it only starts other apps' services.
    from infrastructure.backups.backup_jobs import close_stale_jobs
    from infrastructure.accounts.throttle import clear_expired_windows
    from infrastructure.audit.services import prune_old_audit
    from infrastructure.backups.services import run_retention
    from infrastructure.backups import duplicate_audit, ip_suggestions, repositories as backup_storage
    from infrastructure.backups.recovery import recheck
    from infrastructure.commandlog.services import prune_old_events
    from config import container
    from infrastructure.monitoring.services import ping_monitor_tick
    from infrastructure.radius.services import prune_old_admin_log, prune_old_logins
    from infrastructure.scheduling.services import change_backup_tick, scheduler_tick
    from infrastructure.snmp.services import snmp_poll_tick

    try:
        close_stale_jobs()
    except Exception:
        logger.warning("Could not close stale jobs on startup", exc_info=True)
    finally:
        try:
            connections.close_all()
        except Exception:
            pass
    threading.Thread(target=_warm_backup_index, name="backup-index", daemon=True).start()
    _run_forever("scheduler", scheduler_tick, 30, first_delay=30)
    _run_forever("change-backup", change_backup_tick, 60, first_delay=90)    # System Settings: backup on change
    _run_forever("snapshot-verification", recheck, 15, first_delay=45)
    _run_index_worker("duplicate-ip-audit", duplicate_audit.maintain, first_delay=120)
    _run_index_worker("ip-suggestion-maintenance", lambda: ip_suggestions.refresh(backup_storage), first_delay=2)
    _run_forever("retention", run_retention, 24 * 3600, first_delay=120)
    _run_forever("command-history-retention", prune_old_events, 24 * 3600, first_delay=180)
    _run_forever("session-report-index", lambda: container.session_reports().run_next(container.session_log()), 2, first_delay=1)
    _run_forever("session-report-cache-expiry", lambda: container.session_reports().prune_expired(), 300, first_delay=60)
    _run_forever("radius-login-retention", prune_old_logins, 3600, first_delay=240)
    _run_forever("audit-retention", prune_old_audit, 24 * 3600, first_delay=300)
    _run_forever("radius-audit-retention", prune_old_admin_log, 24 * 3600, first_delay=330)
    _run_forever("clear-throttle", clear_expired_windows, 300, first_delay=60)
    _run_forever("clear-sessions", _clear_expired_sessions, 24 * 3600, first_delay=360)
    from config import container
    _run_forever("blocked-login-audit", container.audit().flush_blocked, 60, first_delay=60)
    _run_forever("break-glass", lambda: container.session_log().check_break_glass(), 60, first_delay=100)
    _run_forever("snmp-poll", snmp_poll_tick, 60, first_delay=45)
    if settings.PING_SECONDS > 0:
        _run_forever("ping-monitor", ping_monitor_tick, max(5, settings.PING_SECONDS), first_delay=10)
