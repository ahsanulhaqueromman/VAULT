"""`python manage.py syslog_receive`: the syslog receiver for Command History (see infrastructure/commandlog/syslog_receiver.py).

Production: started by systemd (deploy/systemd/vault-syslog.service), which gives it the right to use port 514
without running as root. Settings in .env: SYSLOG_HOST (default dual-stack IPv4/IPv6; explicit 0.0.0.0 keeps IPv4 only), SYSLOG_PORT (default 514, UDP and TCP)
and DBMS_SYSLOG_UDP (default 1; 0 = TCP only, when every device sends over TCP).
DBMS_SYSLOG_RATE_PER_SECOND configures per-device parsing capacity (default 2000, 0 = no per-device limit).
"""
import os
import signal

from django.core.management.base import BaseCommand, CommandError

from infrastructure.commandlog.syslog_receiver import GLOBAL_RATE_PER_SECOND, RATE_PER_SECOND, Receiver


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
        receiver = Receiver(opts["host"], opts["port"], out=self.stdout.write,
                            udp=_switch("DBMS_SYSLOG_UDP", "1"),
                            exact_only=_switch("DBMS_SYSLOG_EXACT_ONLY", "0"),
                            rate_limit=_rate_limit(os.environ.get("DBMS_SYSLOG_RATE_PER_SECOND", RATE_PER_SECOND)))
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
