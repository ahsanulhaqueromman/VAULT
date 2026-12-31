"""`python manage.py syslog_receive`: the syslog receiver for Command History (see infrastructure/commandlog/syslog_receiver.py).

Production: started by systemd (deploy/systemd/vault-syslog.service), which gives it the right to use port 514
without running as root. Settings in .env: SYSLOG_HOST (default dual-stack IPv4/IPv6; explicit 0.0.0.0 keeps IPv4 only), SYSLOG_PORT (default 514, UDP and TCP)
and DBMS_SYSLOG_UDP (default 1; 0 = TCP only, when every device sends over TCP).
DBMS_SYSLOG_RATE_PER_SECOND configures per-device parsing capacity (default 2000, 0 = no per-device limit).
DBMS_SYSLOG_TCP_TOTAL and DBMS_SYSLOG_STATS_SOURCES configure receiver capacity; DBMS_SYSLOG_SPOOL_MIB
(default 256, 0 disables durable storage) bounds the local SQLite spool under DBMS_DATA.
"""
import os
import signal
import sqlite3

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from infrastructure.commandlog.syslog_receiver import (GLOBAL_RATE_PER_SECOND, RATE_PER_SECOND, Receiver,
                                                        TCP_TOTAL, TCP_TOTAL_MAX, STATS_SOURCES,
                                                        STATS_SOURCES_MAX)
from infrastructure.commandlog.syslog_spool import DurableSpool, SpoolError


def _switch(name, default):
    value = os.environ.get(name, default).strip().lower()
    if value in ("0", "false", "no", "off"):
        return False
    if value in ("1", "true", "yes", "on"):
        return True
    raise CommandError(f"Use 0 or 1 for {name}. Check the intended syslog transport before starting.")


def _rate_limit(value):
    try:
        rate = int(value)
    except (TypeError, ValueError):
        raise CommandError("DBMS_SYSLOG_RATE_PER_SECOND must be an integer") from None
    if not 0 <= rate <= GLOBAL_RATE_PER_SECOND:
        raise CommandError(f"DBMS_SYSLOG_RATE_PER_SECOND must be between 0 and {GLOBAL_RATE_PER_SECOND}")
    return rate


def _bounded_int(name, default, minimum, maximum):
    try:
        value = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        raise CommandError(f"{name} must be an integer") from None
    if not minimum <= value <= maximum:
        raise CommandError(f"{name} must be between {minimum} and {maximum}")
    return value


def _tcp_capacity(warn):
    limit = _bounded_int("DBMS_SYSLOG_TCP_TOTAL", TCP_TOTAL, 1, TCP_TOTAL_MAX)
    try:
        import resource
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (ImportError, OSError, ValueError):
        return limit
    if soft == resource.RLIM_INFINITY:
        return limit
    # Leave room for selector, listeners, journals, DB connections and logs.
    available = max(0, soft - 512)
    if limit > available:
        if "DBMS_SYSLOG_TCP_TOTAL" in os.environ or not available:
            raise CommandError(f"DBMS_SYSLOG_TCP_TOTAL={limit} exceeds the process file-descriptor "
                               f"budget ({soft}); raise systemd LimitNOFILE to at least {limit + 512} "
                               "or lower the configured TCP cap")
        warn(f"TCP capacity reduced to {available} because the process file-descriptor limit is {soft}.")
        return available
    return limit


class Command(BaseCommand):
    help = "Receive syslog from the network devices and keep the commands users ran (Command History)."

    def add_arguments(self, parser):
        parser.add_argument("--host", default=os.environ.get("SYSLOG_HOST"))
        parser.add_argument("--port", type=int, default=int(os.environ.get("SYSLOG_PORT", "514")))

    def handle(self, *args, **opts):
        stop = {"now": False}

        def ask_stop(*_):
            stop["now"] = True

        signal.signal(signal.SIGTERM, ask_stop)
        signal.signal(signal.SIGINT, ask_stop)
        tcp_total = _tcp_capacity(self.stderr.write)
        stats_sources = _bounded_int("DBMS_SYSLOG_STATS_SOURCES", STATS_SOURCES, 1, STATS_SOURCES_MAX)
        spool_mib = _bounded_int("DBMS_SYSLOG_SPOOL_MIB", 256, 0, 4096)
        if 0 < spool_mib < 16:
            raise CommandError("DBMS_SYSLOG_SPOOL_MIB must be 0 (disabled) or at least 16")
        udp = _switch("DBMS_SYSLOG_UDP", "1")
        exact_only = _switch("DBMS_SYSLOG_EXACT_ONLY", "0")
        rate_limit = _rate_limit(os.environ.get("DBMS_SYSLOG_RATE_PER_SECOND", RATE_PER_SECOND))
        spool = None
        try:
            if spool_mib:
                try:
                    spool = DurableSpool(settings.DATA_DIR / "syslog-spool", spool_mib * 1024 * 1024)
                except (OSError, SpoolError, sqlite3.Error) as exc:
                    raise CommandError("Cannot open the private syslog spool; check directory ownership, "
                                       "size budget, disk space and receiver ownership. "
                                       "Preserve its files for recovery.") from exc
            else:
                self.stderr.write("WARNING: durable syslog spool disabled; process or DB failure can lose pending records.")
            receiver = Receiver(opts["host"], opts["port"], out=self.stdout.write,
                                udp=udp, exact_only=exact_only, rate_limit=rate_limit,
                                tcp_total=tcp_total, stats_sources=stats_sources, spool=spool)
            try:
                receiver.bind()
            except PermissionError:
                raise CommandError(f"No permission to use port {opts['port']}. Run it through the vault-syslog "
                                   "service (it has the right to use port 514) or choose a port above 1023.")
            except OSError as exc:
                raise CommandError(f"Cannot listen on {opts['host']}:{opts['port']}: {exc}. Is another syslog "
                                   "server (rsyslog, syslog-ng) already using this port?  sudo ss -ulnpt | grep ':514 '")
            receiver.run(lambda: stop["now"])
            self.stdout.write("syslog receiver stopped")
        finally:
            if spool is not None:
                spool.close()
