"""The syslog receiver: listens on UDP and TCP (514 by default) and keeps what users did on the network devices.

Run by `manage.py syslog_receive` (systemd unit deploy/systemd/vault-syslog.service), in its own process so the web
server never needs the privileged port. Rules:

  * only addresses on NAS Clients (single addresses or networks) are accepted;
    every other message is counted as "rejected" and thrown away unread
  * at most RATE_PER_SECOND messages per device per second (a device in a log storm cannot fill the database)
  * messages are parsed in memory (syslog_parsers.py) and written in batches every FLUSH_SECONDS
  * only user actions are stored; other messages (link up/down, routing ...) are only counted per device
  * hardware alarms (power supply, fan, temperature, CPU: domain/commandlog/hardware_alarms.py) open and close
    a HardwareAlarm, while System Settings > Hardware alarms is on
  * neither UDP nor plain TCP authenticates the device. A recent TCP sender suppresses UDP copies;
    exact_only can require a single-host NAS entry instead of trusting an entire network.
"""
import ipaddress
import logging
import selectors as io_select
import socket
import time

from django.db import Error as DatabaseError
from django.db import connections
from django.utils import timezone

from domain.commandlog import hardware_alarms, syslog_parsers
from domain.commandlog.syslog_framing import FramingError, is_digit_line_prefix, split_frames
from domain.commandlog.syslog_parsers import redact_command
from infrastructure.commandlog import selectors
from infrastructure.commandlog import services

logger = logging.getLogger("dbms")
MAX_DATAGRAM = 8192
FLUSH_SECONDS = 2
FLUSH_EVENTS = 500
REFRESH_SECONDS = 60
RATE_PER_SECOND = 200
ALARM_RATE_PER_SECOND = 20               # hardware alarms still pass a storm up to this per-IP rate
MAX_PENDING = 20000                      # kept in memory while the database is down, then the oldest go
SAME_MOMENT = 5                          # seconds: a second login / logout message for the same user is a repeat
TCP_PER_DEVICE = 4                       # open TCP connections one device address may hold
TCP_TOTAL = 4000                         # open TCP connections in all (vault-syslog.service: LimitNOFILE)
TCP_IDLE_SECONDS = 3600                  # a silent connection is closed; the device opens a new one
TCP_DEVICE_TTL = 86400                   # seconds before forgetting an idle TCP sender's UDP block


def _plain(ip):
    return ip[7:] if ip.startswith("::ffff:") else ip


class Receiver:
    def __init__(self, host="0.0.0.0", port=514, out=None, udp=True, *, exact_only=False):
        self.exact_only = exact_only
        self.host, self.port, self.out, self.udp = host, port, out or (lambda msg: None), udp
        self.exact, self.networks, self.net_cache = {}, [], {}
        self.events, self.stats = [], {}
        self.alarms, self.alarms_on = [], True     # hardware alarms waiting to be written; the Settings switch
        self.rejected, self.rejected_ip, self.dropped = 0, "", 0
        self.rate_second, self.rate, self.alarm_rate, self.alarm_checked = 0, {}, {}, {}
        self.recent = {}                     # (device, user, login|logout) -> (monotonic time, event)
        self.sock = None                     # UDP
        self.listener = None                 # TCP
        self.tcp_devices = {}                # ip -> monotonic last-seen: UDP with its address is refused while fresh
        self.conns = {}                      # TCP socket -> {"ip", "buf", "seen"}
        self.poll = None

    # ---- setup -------------------------------------------------------------------------------------------
    def bind(self):
        """UDP (unless turned off) and TCP on the same port. TCP that cannot start is reported, not fatal,
        while UDP runs."""
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        if self.udp:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            except OSError:
                pass
            sock.bind((self.host, self.port))
            sock.setblocking(False)
            self.sock = sock
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.host, self.port))
            listener.listen(128)
        except OSError as exc:
            listener.close()
            if not self.udp:
                raise
            self.out(f"TCP {self.port} is not available ({exc}): receiving over UDP only")
            return
        listener.setblocking(False)
        self.listener = listener

    def refresh(self):
        """Re-read the allowed devices (NAS Clients) and the Hardware alarms switch; keeps the old values on a
        database error."""
        try:
            exact, networks = selectors.allowed_sources()
            self.exact, self.networks = exact, [] if self.exact_only else networks
            self.net_cache = {}
            self.alarms_on = services.hardware_alarms_on()
            for conn, state in list(self.conns.items()):
                if self.vendor_of(state["ip"]) is None:
                    self.drop(conn)
        except DatabaseError:
            logger.warning("Syslog receiver: could not read the device list; keeping the previous one")
        finally:
            connections.close_all()
        return len(self.exact) + len(self.networks)

    def vendor_of(self, ip):
        """NAS vendor type of an allowed sender ("" when unknown), or None when the sender is not allowed."""
        if ip in self.exact:
            return self.exact[ip]
        if ip not in self.net_cache:
            found = None
            try:
                addr = ipaddress.ip_address(ip)
                best = -1
                for net, vendor in self.networks:
                    if addr.version == net.version and addr in net and net.prefixlen > best:
                        found, best = vendor, net.prefixlen
            except ValueError:
                pass
            if len(self.net_cache) > 50000:
                self.net_cache = {}
            self.net_cache[ip] = found
        return self.net_cache[ip]

    def reject(self, ip):
        self.rejected += 1
        self.rejected_ip = ip

    # ---- one message -----------------------------------------------------------------------------------------
    def handle(self, data, ip, tcp=False):
        if not tcp and not self.udp:
            self.dropped += 1
            return
        ip = _plain(ip)
        vendor = self.vendor_of(ip)
        if vendor is None:
            self.reject(ip)
            return
        if not tcp and ip in self.tcp_devices:
            if (time.monotonic() - self.tcp_devices[ip]) <= TCP_DEVICE_TTL or any(
                c["ip"] == ip for c in self.conns.values()
            ):
                self.dropped += 1              # a forged UDP copy of a device that sends over TCP
                return
            self.tcp_devices.pop(ip, None)
        second = int(time.monotonic())
        if second != self.rate_second:
            self.rate_second, self.rate, self.alarm_rate, self.alarm_checked = second, {}, {}, {}
        self.rate[ip] = self.rate.get(ip, 0) + 1
        if self.rate[ip] > RATE_PER_SECOND:
            if (
                self.alarms_on
                and self.alarm_rate.get(ip, 0) < ALARM_RATE_PER_SECOND
                and self.alarm_checked.get(ip, 0) < ALARM_RATE_PER_SECOND * 4
            ):
                self.alarm_checked[ip] = self.alarm_checked.get(ip, 0) + 1
                try:
                    alarm = hardware_alarms.parse(data[:MAX_DATAGRAM])
                except Exception:
                    alarm = None
                if alarm:
                    self.alarm_rate[ip] = self.alarm_rate.get(ip, 0) + 1
                    alarm["device_ip"], alarm["at"] = ip, timezone.now()
                    self.alarms.append(alarm)
                    return
            self.dropped += 1
            return
        if ip not in self.stats and len(self.stats) >= 10000:
            self.dropped += 1
            return
        stat = self.stats.setdefault(ip, {"received": 0, "recognized": 0, "sample": ""})
        stat["received"] += 1
        if not stat.get("hostname"):
            stat["hostname"] = syslog_parsers.hostname(data[:MAX_DATAGRAM])
        event = syslog_parsers.parse(data[:MAX_DATAGRAM], vendor)
        if event:
            stat["recognized"] += 1
            if self.is_repeat(ip, event):
                return
            event["device_ip"], event["at"] = ip, timezone.now()
            self.events.append(event)
            return
        try:
            alarm = hardware_alarms.parse(data[:MAX_DATAGRAM]) if self.alarms_on else None
        except Exception:                      # a strange message must never stop the receiver
            alarm = None
        if alarm:
            stat["recognized"] += 1
            alarm["device_ip"], alarm["at"] = ip, timezone.now()
            self.alarms.append(alarm)
        else:
            text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
            stat["sample"] = redact_command(text, 500)

    def is_repeat(self, ip, event):
        """Huawei (and others) report one login or logout in two messages (SHELL and SSH): keep one, with the
        user's address and the protocol taken from whichever message has them."""
        if event["kind"] not in ("login", "logout"):
            return False
        key, now = (ip, event["username"], event["kind"]), time.monotonic()
        seen = self.recent.get(key)
        if len(self.recent) > 10000:
            self.recent = {k: v for k, v in self.recent.items() if now - v[0] <= SAME_MOMENT}
        if seen and now - seen[0] <= SAME_MOMENT:
            first = seen[1]
            if first["source_ip"] and event["source_ip"] and first["source_ip"] != event["source_ip"]:
                self.recent[key] = (now, event)
                return False
            if first.get("_flushed"):
                # Already persisted: keep message 2 only if it supplies source_ip or command that was missing
                adds_info = (bool(event["source_ip"]) and not first["source_ip"]) or (
                    bool(event["command"]) and not first["command"])
                if not adds_info:
                    return True
                self.recent[key] = (now, event)
                return False
            first["source_ip"] = first["source_ip"] or event["source_ip"]
            first["command"] = first["command"] or event["command"]
            return True
        self.recent[key] = (now, event)
        return False

    # ---- TCP ---------------------------------------------------------------------------------------------------
    def accept(self):
        try:
            conn, addr = self.listener.accept()
        except OSError:
            return
        ip = _plain(addr[0])
        per_device = sum(1 for c in self.conns.values() if c["ip"] == ip)
        if self.vendor_of(ip) is None:
            self.reject(ip)
            conn.close()
            return
        if per_device >= TCP_PER_DEVICE or len(self.conns) >= TCP_TOTAL:
            self.dropped += 1
            conn.close()
            return
        conn.setblocking(False)
        self.conns[conn] = {"ip": ip, "buf": b"", "seen": time.monotonic()}
        if self.poll is not None:
            self.poll.register(conn, io_select.EVENT_READ)

    def receive(self, conn):
        state = self.conns.get(conn)
        if state is None:
            return
        try:
            chunk = conn.recv(65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            chunk = b""
        if not chunk:
            tail = state["buf"].strip(b"\r\n")
            if tail and (not tail[:1].isdigit() or is_digit_line_prefix(tail)):
                self.tcp_devices[state["ip"]] = time.monotonic()
                self.handle(tail, state["ip"], tcp=True)
            self.drop(conn)
            return
        state["seen"] = time.monotonic()
        self.feed(state, chunk, conn)

    def feed(self, state, chunk, conn=None):
        """Bytes from one TCP connection: complete messages are handled, the rest waits for more."""
        try:
            frames, state["buf"] = split_frames(state["buf"] + chunk)
        except FramingError:
            logger.warning("Syslog receiver: %s sent something that is not syslog over TCP; connection closed",
                           state["ip"])
            if conn is not None:
                self.drop(conn)
            return
        if frames:
            self.tcp_devices[state["ip"]] = time.monotonic()
        for frame in frames:
            self.handle(frame, state["ip"], tcp=True)

    def drop(self, conn):
        self.conns.pop(conn, None)
        if self.poll is not None:
            try:
                self.poll.unregister(conn)
            except (KeyError, ValueError):
                pass
        conn.close()

    def close_idle(self, now):
        for conn in [c for c, st in self.conns.items() if now - st["seen"] > TCP_IDLE_SECONDS]:
            self.drop(conn)
        active_ips = {st["ip"] for st in self.conns.values()}
        for ip in [ip for ip, ts in self.tcp_devices.items() if ip not in active_ips and now - ts > TCP_DEVICE_TTL]:
            self.tcp_devices.pop(ip, None)

    # ---- UDP ---------------------------------------------------------------------------------------------------
    def read_udp(self):
        for _ in range(1000):                  # drain what is queued, then let TCP have its turn
            try:
                data, addr = self.sock.recvfrom(MAX_DATAGRAM)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                logger.warning("Syslog receiver: UDP receive error", exc_info=True)
                return
            self.handle(data, addr[0])

    # ---- writing -----------------------------------------------------------------------------------------------
    def flush(self, beat=False):
        if not (self.events or self.stats or self.alarms or beat):
            return True
        try:
            services.record(self.events, self.stats)
            for event in self.events:
                event["_flushed"] = True
            self.events, self.stats = [], {}
            if self.alarms:
                services.record_alarms(self.alarms)
                self.alarms = []
            if beat or self.rejected or self.dropped:
                services.heartbeat(self.port, self.rejected, self.rejected_ip, self.dropped)
                self.rejected, self.rejected_ip, self.dropped = 0, "", 0
            return True
        except DatabaseError:
            logger.warning("Syslog receiver: database not reachable; %s events and %s hardware alarms wait in memory",
                           len(self.events), len(self.alarms), exc_info=True)
            self.dropped += max(0, len(self.events) - MAX_PENDING) + max(0, len(self.alarms) - MAX_PENDING)
            if len(self.events) > MAX_PENDING:
                self.events = self.events[-MAX_PENDING:]
            if len(self.alarms) > MAX_PENDING:
                self.alarms = self.alarms[-MAX_PENDING:]
            return False
        finally:
            connections.close_all()

    # ---- main loop ---------------------------------------------------------------------------------------------
    def run(self, should_stop=lambda: False):
        if self.sock is None and self.listener is None:
            self.bind()
        n = self.refresh()
        try:
            services.heartbeat(self.port, started=True)
        except DatabaseError:
            logger.warning("Syslog receiver: database not reachable at start", exc_info=True)
        finally:
            connections.close_all()
        self.poll = io_select.DefaultSelector()
        for sock in (self.sock, self.listener):
            if sock is not None:
                self.poll.register(sock, io_select.EVENT_READ)
        ways = " and ".join(name for name, sock in (("UDP", self.sock), ("TCP", self.listener)) if sock is not None)
        self.out(f"VAULT syslog receiver on {ways} {self.host}:{self.port} - {n} allowed source(s), "
                 f"exact-only={self.exact_only}. Plain transport: no encryption or authenticated identity.")
        last_flush = last_refresh = last_beat = time.monotonic()
        while not should_stop():
            try:
                for key, _ in self.poll.select(timeout=1.0):
                    if key.fileobj is self.sock:
                        self.read_udp()
                    elif key.fileobj is self.listener:
                        self.accept()
                    else:
                        self.receive(key.fileobj)
            except OSError:
                logger.warning("Syslog receiver: socket error", exc_info=True)
                time.sleep(1)
            now = time.monotonic()
            beat = now - last_beat >= selectors.HEARTBEAT_SECONDS
            if beat or len(self.events) >= FLUSH_EVENTS or now - last_flush >= FLUSH_SECONDS:
                if self.flush(beat) and beat:
                    last_beat = now
                last_flush = now
            if now - last_refresh >= REFRESH_SECONDS:
                self.refresh()
                self.close_idle(now)
                last_refresh = now
        self.flush(beat=True)
        for conn in list(self.conns):
            self.drop(conn)
        for sock in (self.sock, self.listener):
            if sock is not None:
                sock.close()
        self.poll.close()
