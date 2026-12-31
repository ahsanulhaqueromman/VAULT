"""Composition root: the one place that picks an adapter for every port and builds the use cases.

Presentation asks this module for use cases and services; nothing else imports
infrastructure adapters by name. Tests build the use cases with in-memory fakes instead.
"""
from functools import lru_cache


@lru_cache(maxsize=1)
def audit():
    """The audit trail: record an action, read the trail and the sign-in history."""
    from application.audit.use_cases import AuditUseCases
    from infrastructure.audit.repositories import DjangoAuditStore
    return AuditUseCases(store=DjangoAuditStore())


@lru_cache(maxsize=1)
def accounts():
    from application.accounts.use_cases import AccountUseCases
    from infrastructure.accounts import adapters
    from infrastructure.accounts.throttle import DatabaseLoginThrottle
    from infrastructure.accounts.queries import DjangoAccountQueries
    return AccountUseCases(repo=adapters.DjangoUserRepository(), passwords=adapters.DjangoPasswordChecker(),
                           throttle=DatabaseLoginThrottle(), sessions=adapters.DjangoSessionRevoker(),
                           uow=adapters.DjangoUnitOfWork(), queries=DjangoAccountQueries(audit=audit()))


@lru_cache(maxsize=1)
def web_sessions():
    from infrastructure.accounts.adapters import WebSessions
    return WebSessions()


@lru_cache(maxsize=1)
def backups():
    """Back up now / Stop, Backup Jobs, Activity Logs, the audit trail, notifications, saved versions and the
    reports (domain/backups/ports.py: the infrastructure/backups modules implement them)."""
    from django.utils import timezone
    from application.backups.use_cases import BackupUseCases
    from infrastructure.backups import backup_jobs, change_reports, selectors, services, summary_report
    from infrastructure.monitoring.adapters import PingMonitor
    return BackupUseCases(queries=selectors, actions=services, jobs=backup_jobs, reports=change_reports,
                          summary=summary_report, audit=audit(), radius=radius_queries(), clock=timezone.localtime,
                          alarms=session_log(), pings=PingMonitor(), snmp=snmp())


@lru_cache(maxsize=1)
def session_log():
    """Session Log: Command History, sessions, the syslog receiver and senders, Authentication Audit's From."""
    from django.utils import timezone
    from application.commandlog.use_cases import SessionLogUseCases
    from infrastructure.commandlog.store import DjangoRadiusLogins, DjangoSessionLogStore
    return SessionLogUseCases(store=DjangoSessionLogStore(), radius=DjangoRadiusLogins(), clock=timezone.now)


@lru_cache(maxsize=1)
def session_reports():
    from infrastructure.commandlog import report_index
    return report_index


RADIUS_DOWN = "The RADIUS database is not reachable. Check the RADIUS_DB_* settings."


def radius_queries():
    """Reads of the FreeRADIUS database; a database that is down raises Unavailable (HTTP 503)."""
    from infrastructure.radius import selectors
    from infrastructure.shared.guarded import guarded
    return guarded(selectors, RADIUS_DOWN)


@lru_cache(maxsize=1)
def radius():
    """RADIUS users, NAS Clients and Authentication Audit (domain/radius/ports.py: the FreeRADIUS database,
    guarded so a database that is down raises Unavailable)."""
    from application.radius.use_cases import RadiusUseCases
    from infrastructure.radius import services
    from infrastructure.shared.guarded import guarded
    return RadiusUseCases(directory=radius_queries(), admin=guarded(services, RADIUS_DOWN),
                          session_log=session_log())


@lru_cache(maxsize=1)
def scheduling():
    """The Settings page: schedule, parallel sessions, how long logs are kept."""
    from django.conf import settings
    from django.utils import timezone
    from application.scheduling.use_cases import SchedulingUseCases
    from infrastructure.backups import backup_jobs as jobs
    from infrastructure.scheduling.store import DjangoSettingsStore
    return SchedulingUseCases(store=DjangoSettingsStore(), jobs=jobs, clock=timezone.localtime,
                              max_workers=settings.MAX_WORKERS, default_workers=settings.WORKERS)


@lru_cache(maxsize=1)
def device_directory():
    """Read-only device inventory for the other features (domain/devices/ports.py DeviceDirectory)."""
    from infrastructure.devices import queries
    return queries


@lru_cache(maxsize=1)
def monitoring():
    """The Ping column and the Dashboard."""
    from django.conf import settings
    from django.utils import timezone
    from application.monitoring.use_cases import DashboardUseCases
    from infrastructure.monitoring import adapters
    return DashboardUseCases(devices=device_directory(), backups=adapters.DjangoBackupStats(),
                             health=adapters.ServerHealth(), pings=adapters.PingMonitor(),
                             radius=adapters.RadiusAccess(), cache=adapters.DjangoCache(), scheduling=scheduling(),
                             session_log=session_log(), clock=timezone.localtime,
                             ping_seconds=settings.PING_SECONDS, snmp=snmp())


@lru_cache(maxsize=1)
def devices():
    from application.devices.use_cases import DeviceUseCases
    from core.netguard import inventory_mode
    from infrastructure.devices.initial_backup import JobRunnerInitialBackup
    from infrastructure.devices.repositories import DjangoDeviceRepository
    from infrastructure.monitoring.adapters import PingMonitor
    from infrastructure.shared.secret_box import FernetSecretBox
    return DeviceUseCases(repo=DjangoDeviceRepository(), box=FernetSecretBox(),
                          initial_backup=JobRunnerInitialBackup(), pings=PingMonitor(), snmp=snmp(),
                          inventory_policy=inventory_mode)


@lru_cache(maxsize=1)
def racks():
    from application.racks.use_cases import RackUseCases
    from infrastructure.racks import pdf_report
    from infrastructure.racks.repositories import DjangoRackRepository
    return RackUseCases(repo=DjangoRackRepository(), devices=device_directory(), pdf=pdf_report, snmp=snmp())


def ip_refresh():
    """Shared IP inventory refresh queue, consumed by the existing worker."""
    from infrastructure.snmp import ip_refresh
    return ip_refresh


@lru_cache(maxsize=1)
def snmp():
    """SNMPv2c profiles, inventory/uptime polling, live interface status & optical power."""
    from django.conf import settings
    from django.utils import timezone
    from application.snmp.use_cases import SnmpUseCases
    from infrastructure.monitoring.adapters import DjangoCache
    from infrastructure.scheduling.store import DjangoSettingsStore
    from infrastructure.shared.secret_box import FernetSecretBox
    from infrastructure.snmp.client import UdpSnmpClient
    from infrastructure.snmp.repositories import DjangoRackSyncAdapter, DjangoSnmpRepository
    return SnmpUseCases(repo=DjangoSnmpRepository(), devices=device_directory(),
                        client=UdpSnmpClient(max_walk_rows=settings.SNMP_MAX_WALK_ROWS,
                                             address_walk_packets=settings.SNMP_ADDRESS_WALK_PACKETS,
                                             address_walk_seconds=settings.SNMP_ADDRESS_WALK_SECONDS,
                                             poll_deadline_seconds=settings.SNMP_POLL_DEADLINE_SECONDS),
                        box=FernetSecretBox(), clock=timezone.now, cache=DjangoCache(),
                        rack_sync=DjangoRackSyncAdapter(), settings_store=DjangoSettingsStore())


@lru_cache(maxsize=1)
def device_tools():
    from application.devices.use_cases import DeviceTools
    from infrastructure.devices import operations
    return DeviceTools(operations)
