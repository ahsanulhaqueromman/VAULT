"""The syslog receiver: listens on UDP and TCP (514 by default) and keeps what users did on the network devices.

Run by `manage.py syslog_receive` (systemd unit deploy/systemd/vault-syslog.service), in its own process so the web
server never needs the privileged port. Rules:

  * only addresses on NAS Clients (single addresses or networks) are accepted;
    every other message is counted as "rejected" and thrown away unread
  * every allowed message is counted; normal parsing has configurable per-device and global storm bounds
    with a small reserve for user actions and hardware alarms; skipped classification is counted as dropped
  * parsed rows are checkpointed to a private bounded durable FIFO before database delivery
    in production; no raw syslog packets are retained
  * all recognized user actions are stored without receipt-time deduplication; other messages (link up/down,
    routing ...) are only counted per device, with the last redacted unrecognized sample
  * hardware alarms (power supply, fan, temperature, CPU: domain/commandlog/hardware_alarms.py) open and close
    a HardwareAlarm, while System Settings > Hardware alarms is on
  * neither UDP nor plain TCP authenticates the device. A recent TCP sender suppresses UDP copies;
    exact_only can require a single-host NAS entry instead of trusting an entire network.
"""
import errno
import ipaddress
import logging
import selectors as io_select
import socket
import time
from collections import Counter
from itertools import islice

from django.db import Error as DatabaseError
from django.db import connections
from django.utils import timezone

from domain.commandlog import hardware_alarms, syslog_parsers
from domain.commandlog.syslog_framing import FramingError, is_digit_line_prefix, split_frames
from domain.commandlog.syslog_parsers import redact_command
from infrastructure.commandlog import selectors
from infrastructure.commandlog import services
from infrastructure.commandlog.syslog_spool import SpoolError

logger = logging.getLogger("dbms")
MAX_DATAGRAM = 8192
FLUSH_SECONDS = 2
FLUSH_EVENTS = 500
REFRESH_SECONDS = 60
RATE_PER_SECOND = 2000                   # per-device parsing limit; 0 disables only this bound
GLOBAL_RATE_PER_SECOND = 50000          # one receiver process; bounds CPU even with no per-device cap
PRIORITY_RATE_PER_SECOND = 100          # user-action events still pass a storm, up to this per-IP reserve
ALARM_RATE_PER_SECOND = 20              # hardware alarm reserve is independent of the user-action reserve
PRIORITY_CHECKS_PER_SECOND = 1000       # global reserve parsing is itself bounded
MAX_PENDING = 20000                     # bounded emergency memory if the spool cannot write
TCP_PER_DEVICE = 4                       # open TCP connections one device address may hold
TCP_TOTAL = 4000                         # compatible default; configurable subject to process FD limit
TCP_TOTAL_MAX = 60000
TCP_BUFFER_BYTES = 128 * 1024 * 1024    # aggregate incomplete TCP frames, not per socket
TCP_RECENT_LIMIT = 120000               # bound recent-sender UDP suppression across reconnect churn
STATS_SOURCES = 10000                    # compatible bound on distinct buffered counter sources
STATS_SOURCES_MAX = 100000
CHECKPOINT_INTERVAL = 0.5               # local durability window for a small batch
CHECKPOINT_STATS = 1000                  # cap the size of a single durable batch
CHECKPOINT_BATCHES = 4                   # local disk writes per regular checkpoint
REPLAY_BATCHES = 8                       # DB batches per receiver iteration
SPOOL_RETRY_SECONDS = 1.0
TCP_IDLE_SECONDS = 3600                  # a silent connection is closed; the device opens a new one
TCP_DEVICE_TTL = 86400                   # seconds before forgetting an idle TCP sender's UDP block


def _plain(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return str(getattr(addr, "ipv4_mapped", None) or addr)
    except ValueError:
        return ip


class Receiver:
    def __init__(self, host=None, port=514, out=None, udp=True, *, exact_only=False, rate_limit=RATE_PER_SECOND,
                 tcp_total=TCP_TOTAL, stats_sources=STATS_SOURCES, spool=None):
        if not isinstance(rate_limit, int) or not 0 <= rate_limit <= GLOBAL_RATE_PER_SECOND:
            raise ValueError(f"syslog rate limit must be between 0 and {GLOBAL_RATE_PER_SECOND}")
        if not isinstance(tcp_total, int) or not 1 <= tcp_total <= TCP_TOTAL_MAX:
            raise ValueError(f"syslog TCP limit must be between 1 and {TCP_TOTAL_MAX}")
        if not isinstance(stats_sources, int) or not 1 <= stats_sources <= STATS_SOURCES_MAX:
            raise ValueError(f"syslog source limit must be between 1 and {STATS_SOURCES_MAX}")
        self.rate_limit = rate_limit
        self.tcp_total, self.stats_sources = tcp_total, stats_sources
        self.spool = spool
        self._spool_retry_at = 0.0
        self._spool_warn_at = -60.0
        self._overflow_since_warn = 0
        self._last_checkpoint = 0.0
        self._spool_drain_pending = spool is not None
        self.exact_only = exact_only
        self._default_host = host is None
        self.host, self.port, self.out, self.udp = host or ("::" if socket.has_ipv6 else "0.0.0.0"), port, out or (lambda msg: None), udp
        self.exact, self.networks, self.net_cache = {}, [], {}
        self.events, self.stats = [], {}
        self.alarms, self.alarms_on = [], True     # hardware alarms waiting to be written; the Settings switch
        self.rejected, self.rejected_ip, self.dropped = 0, "", 0
        self.rate_second, self.rate, self.alarm_rate = 0, {}, {}
        self.total_rate, self.priority_checks = 0, 0
        self.priority_rate, self.priority_checked = {}, {}
        self.sock = None                     # UDP
        self.listener = None                 # TCP
        self.tcp_devices = {}                # ip -> monotonic last-seen: UDP with its address is refused while fresh
        self.tcp_overflow_until = 0.0        # fail closed for UDP while a recent TCP identity could not fit
        self.buffered_bytes = 0
        self.conns = {}                      # TCP socket -> {"ip", "buf", "seen"}
        self.connection_counts = Counter()   # per-IP admission/suppression in O(1)
        self.poll = None

    # ---- setup -------------------------------------------------------------------------------------------
    def _listener_socket(self, family, kind):
        sock = socket.socket(family, kind)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6 and self.host == "::":
                # Explicitly retain IPv4 reception even on hosts with v6-only
                # defaults. Mapped peers are normalized before the NAS check.
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            if kind == socket.SOCK_DGRAM:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                except OSError:
                    pass
            sock.bind((self.host, self.port))
            if kind == socket.SOCK_STREAM:
                sock.listen(128)
            sock.setblocking(False)
            return sock
        except BaseException:
            sock.close()
            raise

    def bind(self):
        """Default to dual-stack; keep an explicit IPv4 or IPv6 bind unchanged."""
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        try:
            self._bind_family(family)
        except OSError as exc:
            unsupported = (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL, errno.ENOPROTOOPT)
            if not self._default_host or family != socket.AF_INET6 or exc.errno not in unsupported:
                raise
            self.host = "0.0.0.0"
            self.out("IPv6 unavailable; receiving syslog on IPv4 only")
            self._bind_family(socket.AF_INET)

    def _bind_family(self, family):
        if self.udp:
            self.sock = self._listener_socket(family, socket.SOCK_DGRAM)
            self.port = self.sock.getsockname()[1]
        try:
            self.listener = self._listener_socket(family, socket.SOCK_STREAM)
            self.port = self.listener.getsockname()[1]
        except OSError as exc:
            if self.sock is None:
                raise
            self.out(f"TCP {self.port} is not available ({exc}): receiving over UDP only")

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
        if not tcp:
            now = time.monotonic()
            if now < self.tcp_overflow_until:
                self.dropped += 1              # an untracked recent TCP identity could be this sender
                return
            if ip in self.tcp_devices:
                if now - self.tcp_devices[ip] <= TCP_DEVICE_TTL or self.connection_counts[ip]:
                    self.dropped += 1          # a forged UDP copy of a device that sends over TCP
                    return
                self.tcp_devices.pop(ip, None)
        if ip not in self.stats:
            if self.spool is not None and len(self.stats) >= min(CHECKPOINT_STATS, self.stats_sources):
                self.checkpoint()
            if len(self.stats) >= self.stats_sources:
                self.dropped += 1
                return
        stat = self.stats.setdefault(ip, {"received": 0, "recognized": 0, "sample": ""})
        stat["received"] += 1
        second = int(time.monotonic())
        if second != self.rate_second:
            self.rate_second, self.rate, self.alarm_rate = second, {}, {}
            self.total_rate, self.priority_checks = 0, 0
            self.priority_rate, self.priority_checked = {}, {}
        self.total_rate += 1
        # Checkpointing source stats no longer bounds the per-second IP map;
        # independently prevent a wide allowlisted range from exhausting RAM.
        if ip not in self.rate and len(self.rate) >= self.stats_sources:
            self.dropped += 1
            return
        self.rate[ip] = self.rate.get(ip, 0) + 1
        overloaded = ((self.rate_limit and self.rate[ip] > self.rate_limit)
                      or self.total_rate > GLOBAL_RATE_PER_SECOND)

        if overloaded:
            # A flood of normal messages should not consume the entire audit or alarm
            # capacity. Inspect a bounded reserve while accounting for every received
            # message and surfacing any skipped classification through the drop counter.
            if (self.priority_checks >= PRIORITY_CHECKS_PER_SECOND
                    or self.priority_checked.get(ip, 0) >= PRIORITY_RATE_PER_SECOND * 4):
                self.dropped += 1
                return
            self.priority_checks += 1
            self.priority_checked[ip] = self.priority_checked.get(ip, 0) + 1

        payload = data[:MAX_DATAGRAM]
        if not stat.get("hostname"):
            stat["hostname"] = syslog_parsers.hostname(payload)
        event = syslog_parsers.parse(payload, vendor)
        if event:
            if overloaded:
                if self.priority_rate.get(ip, 0) >= PRIORITY_RATE_PER_SECOND:
                    self.dropped += 1
                    return
                self.priority_rate[ip] = self.priority_rate.get(ip, 0) + 1
            stat["recognized"] += 1
            # Receiver time alone cannot distinguish retransmissions from two real
            # logins/logouts (including rapid reconnects and shared accounts).
            # Retain every parsed record; report assembly reconciles duplicate reports.
            event["device_ip"], event["at"] = ip, timezone.now()
            self.events.append(event)
            self._checkpoint_if_large()
            return
        try:
            alarm = hardware_alarms.parse(payload) if self.alarms_on else None
        except Exception:                      # a strange message must never stop the receiver
            alarm = None
        if alarm:
            if overloaded:
                if self.alarm_rate.get(ip, 0) >= ALARM_RATE_PER_SECOND:
                    self.dropped += 1
                    return
                self.alarm_rate[ip] = self.alarm_rate.get(ip, 0) + 1
            stat["recognized"] += 1
            alarm["device_ip"], alarm["at"] = ip, timezone.now()
            self.alarms.append(alarm)
            self._checkpoint_if_large()
        else:
            # This ordinary log was counted and retained as the latest sample even
            # within the storm reserve. Only messages not classified are drops.
            text = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else payload
            stat["sample"] = redact_command(text, 500)

    # ---- TCP ---------------------------------------------------------------------------------------------------
    def accept(self):
        try:
            conn, addr = self.listener.accept()
        except OSError:
            return
        ip = _plain(addr[0])
        per_device = self.connection_counts[ip]
        if self.vendor_of(ip) is None:
            self.reject(ip)
            conn.close()
            return
        if per_device >= TCP_PER_DEVICE or len(self.conns) >= self.tcp_total:
            self.dropped += 1
            conn.close()
            return
        conn.setblocking(False)
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for opt, val in (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4)):
                if hasattr(socket, opt):
                    conn.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
        except OSError:
            pass
        self.conns[conn] = {"ip": ip, "buf": b"", "seen": time.monotonic()}
        self.connection_counts[ip] += 1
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
                self._remember_tcp(state["ip"])
                self.handle(tail, state["ip"], tcp=True)
            self.drop(conn)
            return
        state["seen"] = time.monotonic()
        self.feed(state, chunk, conn)

    def _remember_tcp(self, ip):
        now = time.monotonic()
        if ip in self.tcp_devices or len(self.tcp_devices) < TCP_RECENT_LIMIT:
            self.tcp_devices[ip] = now
        else:
            # Forgetting recent TCP senders would allow untrusted UDP copies.
            # Stop admitting UDP until the untracked identities have expired.
            if now >= self.tcp_overflow_until:
                logger.error("Syslog recent TCP identity limit exceeded; UDP temporarily refused to preserve sender policy")
            self.tcp_overflow_until = now + TCP_DEVICE_TTL

    def feed(self, state, chunk, conn=None):
        """Bytes from one TCP connection: complete messages are handled, the rest waits for more."""
        try:
            frames, remainder = split_frames(state["buf"] + chunk)
        except FramingError:
            logger.warning("Syslog receiver: %s sent something that is not syslog over TCP; connection closed",
                           state["ip"])
            self.dropped += 1
            if conn is not None:
                self.drop(conn)
            return
        if frames:
            self._remember_tcp(state["ip"])
        for frame in frames:
            self.handle(frame, state["ip"], tcp=True)
        if conn is not None and conn in self.conns:
            size = self.buffered_bytes - len(state["buf"]) + len(remainder)
            if size > TCP_BUFFER_BYTES:
                self.dropped += 1
                self.drop(conn)          # complete frames above were already handled
                return
            self.buffered_bytes = size
        state["buf"] = remainder

    def drop(self, conn):
        state = self.conns.pop(conn, None)
        if state is not None:
            self.buffered_bytes = max(0, self.buffered_bytes - len(state["buf"]))
            ip = state["ip"]
            self.connection_counts[ip] -= 1
            if self.connection_counts[ip] <= 0:
                del self.connection_counts[ip]
        if self.poll is not None:
            try:
                self.poll.unregister(conn)
            except (KeyError, ValueError):
                pass
        conn.close()

    def close_idle(self, now):
        for conn in [c for c, st in self.conns.items() if now - st["seen"] > TCP_IDLE_SECONDS]:
            self.drop(conn)
        active_ips = self.connection_counts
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
    def _checkpoint_if_large(self):
        if self.spool is not None and len(self.events) + len(self.alarms) >= FLUSH_EVENTS:
            self.checkpoint()

    def _bound_emergency_memory(self):
        """If disk is unavailable, retain the oldest evidence; count newly lost records."""
        lost = max(0, len(self.events) - MAX_PENDING) + max(0, len(self.alarms) - MAX_PENDING)
        if lost:
            del self.events[MAX_PENDING:]
            del self.alarms[MAX_PENDING:]
            self.dropped += lost
            self._overflow_since_warn += lost

    def checkpoint(self, *, force=False, limit=CHECKPOINT_BATCHES):
        """Commits locally irrespective of PostgreSQL backoff; newer rows never bypass FIFO."""
        if self.spool is None:
            return True
        now = time.monotonic()
        if not force and now < self._spool_retry_at:
            self._bound_emergency_memory()
            return False
        try:
            n = 0
            while limit is None or n < limit:
                if not (self.events or self.alarms or self.stats or self.rejected or self.dropped
                        or self.spool.has_losses()):
                    break
                events = self.events[:FLUSH_EVENTS]
                alarms = self.alarms[:FLUSH_EVENTS]
                selected = list(islice(self.stats, CHECKPOINT_STATS))
                stats = {ip: self.stats[ip] for ip in selected}
                self.spool.append({"captured_at": timezone.now(),
                                   "events": events, "alarms": alarms, "stats": stats,
                                   "rejected": self.rejected, "rejected_ip": self.rejected_ip,
                                   "dropped": self.dropped})
                if len(events) + len(alarms) >= FLUSH_EVENTS or len(stats) >= CHECKPOINT_STATS:
                    self._spool_drain_pending = True
                del self.events[:len(events)]
                del self.alarms[:len(alarms)]
                for ip in selected:
                    del self.stats[ip]
                self.rejected, self.rejected_ip, self.dropped = 0, "", 0
                n += 1
            self._spool_retry_at = 0.0
            self._last_checkpoint = now
            return True
        except SpoolError:
            self._spool_retry_at = now + SPOOL_RETRY_SECONDS
            self._bound_emergency_memory()
            # Even with a full data queue, reserve a small durable cumulative
            # loss/rejection counter. If storage itself is broken, keep it in
            # memory and expose the failure in the service journal.
            try:
                self.spool.note_loss(rejected=self.rejected, rejected_ip=self.rejected_ip, dropped=self.dropped)
                self.rejected, self.rejected_ip, self.dropped = 0, "", 0
            except SpoolError:
                pass
            if now - self._spool_warn_at >= 60:
                logger.error("Syslog durable spool unavailable or full; %s events and %s alarms wait in "
                             "bounded emergency memory; %s audit/alarm records dropped since last spool warning.",
                             len(self.events), len(self.alarms), self._overflow_since_warn)
                self._overflow_since_warn = 0
                self._spool_warn_at = now
            return False

    def _flush_durable(self, beat=False, shutdown=False):
        # Local checkpoints are independent of PostgreSQL reconnect backoff.
        local_ok = self.checkpoint(force=shutdown, limit=None if shutdown else CHECKPOINT_BATCHES)
        drained = 0
        try:
            for _ in range(REPLAY_BATCHES):
                row = self.spool.peek()
                if row is None:
                    break
                seq, batch = row
                # A process crash between successful DB commit and local
                # acknowledge is safe: the database receipt rejects replay.
                services.record_spooled_batch(self.spool.stream, seq, batch, self.port)
                self.spool.acknowledge(seq)
                drained += 1
            if beat and not drained:
                services.heartbeat(self.port)
            if drained and (not local_ok or shutdown):
                # Reuse pages just freed by the database consumer.
                local_ok = self.checkpoint(force=True, limit=None if shutdown else CHECKPOINT_BATCHES)
            self._spool_drain_pending = self.spool.has_pending()
            return local_ok
        except (DatabaseError, SpoolError):
            self._spool_drain_pending = True
            logger.warning("Syslog receiver could not deliver pending spool batches; they remain queued for retry")
            return False
        finally:
            connections.close_all()

    def flush(self, beat=False, shutdown=False):
        if self.spool is not None:
            return self._flush_durable(beat, shutdown)
        if not (self.events or self.stats or self.alarms or self.rejected or self.dropped or beat):
            return True
        try:
            services.record(self.events, self.stats)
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
            lost = max(0, len(self.events) - MAX_PENDING) + max(0, len(self.alarms) - MAX_PENDING)
            self.dropped += lost
            if lost:
                logger.error("Syslog receiver: backlog capacity exceeded; %s records lost", lost)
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
                 f"exact-only={self.exact_only}, per-device rate={self.rate_limit or 'unlimited'}; "
                 f"global rate={GLOBAL_RATE_PER_SECOND}/s; TCP cap={self.tcp_total}, "
                 f"counter sources cap={self.stats_sources}, durable spool={'on' if self.spool is not None else 'off'}. "
                 "Plain transport: no encryption or authenticated identity.")
        last_flush = last_refresh = last_beat = time.monotonic()
        flush_backoff = 0.0
        next_flush_at = 0.0
        while not should_stop():
            try:
                for key, _ in self.poll.select(timeout=CHECKPOINT_INTERVAL if self.spool is not None else 1.0):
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
            if self.spool is not None and now - self._last_checkpoint >= CHECKPOINT_INTERVAL:
                self.checkpoint()       # continue local persistence even while remote DB is down
            beat = now - last_beat >= selectors.HEARTBEAT_SECONDS
            flush_due = (beat or self._spool_drain_pending or len(self.events) >= FLUSH_EVENTS
                         or now - last_flush >= FLUSH_SECONDS)
            if flush_due and now >= next_flush_at:
                if self.flush(beat):
                    if beat:
                        last_beat = now
                    flush_backoff = 0.0
                    next_flush_at = 0.0
                else:
                    flush_backoff = min(30.0, flush_backoff * 2.0 if flush_backoff else 2.0)
                    next_flush_at = now + flush_backoff
                last_flush = now
            refresh_interval = 5 if (not self.exact and not self.networks) else REFRESH_SECONDS
            if now - last_refresh >= refresh_interval:
                self.refresh()
                self.close_idle(now)
                last_refresh = now
        self.flush(beat=True, shutdown=True)
        if self.spool is not None and (self.events or self.alarms or self.stats or self.dropped or self.rejected):
            # The disk and DB could both be unavailable during shutdown.
            # State the loss explicitly; it cannot be made durable without a
            # functioning filesystem.
            lost = len(self.events) + len(self.alarms)
            logger.error("Syslog shutdown: %s in-memory audit/alarm records and %s source counter rows "
                         "could not be made durable", lost, len(self.stats))
            try:
                self.spool.note_loss(rejected=self.rejected, rejected_ip=self.rejected_ip,
                                     dropped=self.dropped + lost)
            except SpoolError:
                pass
        for conn in list(self.conns):
            self.drop(conn)
        for sock in (self.sock, self.listener):
            if sock is not None:
                sock.close()
        self.poll.close()
