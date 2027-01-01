"""
SSH engine: log in to ONE device and read its configuration. It knows nothing about files or the
database - saving the result is the job of services.py.
"""
from io import StringIO
import logging
import os
import re
import hashlib
from contextlib import contextmanager
import socket
import tempfile
from datetime import datetime
from pathlib import Path
import threading
import time
from dataclasses import dataclass
from importlib.metadata import version as pkg_version
from typing import Optional

from django.conf import settings
from netmiko import ConnectHandler
from paramiko.hostkeys import HostKeyEntry
from netmiko.cisco.cisco_ios import CiscoIosSSH
from netmiko.fortinet.fortinet_ssh import FortinetSSH
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException, ReadTimeout

from core import crypto
from core.netguard import resolve_allowed_host
from domain.backups.login_guard import LoginBlocked
from domain.devices.vendors import ALIASES, get_vendor
from infrastructure.backups import host_trust

logger = logging.getLogger("dbms")

PARAMIKO_VER = pkg_version("paramiko")
# requirements.txt holds paramiko 4.0.0: 5.x has no SHA-1 key exchange or ssh-rsa host key, which old devices need
PARAMIKO_HINT = ("Compare SSH settings with the approved device profile. Review legacy exceptions "
                 "for this endpoint before changing algorithms.")
if int(PARAMIKO_VER.split(".")[0]) >= 5:
    logger.warning("Paramiko %s may exclude legacy SSH devices. Check compatibility against VAULT's "
                   "pinned dependencies before rollout.", PARAMIKO_VER)


BAD_OUTPUT = re.compile(
    r"(?im)^\s*(?:%\s*(?:invalid|incomplete|ambiguous|unrecognized|authorization failed|access denied|bad)\b"
    r"|syntax error|error:|unknown command|unrecognized command|invalid (?:input|command)"
    r"|command (?:authorization )?fail|bad command name|expected end of command)")
MORE = re.compile(
    r"<?-{2,}\s*more\b[^\r\n]*?-{2,}>?|press\s+any\s+key\s+to\s+continue[^\r\n]*|more:\s*<space>[^\r\n]*",
    re.I,
)
# Consume one terminal erase only at a page boundary we actually advanced.
# Keep banner text and all indentation on the next configuration line.
_PAGE_ERASE = re.compile(
    r"^(?:\x1b\[\d+D[ ]+\x1b\[\d+D|\x1b\[2?K|\x08+ *\x08+|[\r\n] *[\r\n]|\r\n|[\r\n])"
)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@dataclass
class FetchedConfig:
    text: str
    hostname: Optional[str]      # name read from the config itself
    prompt: str                  # CLI prompt name, used when the config has no hostname


def cli_error(text):
    """First error line if the device replied with an error (or nothing) instead of a config."""
    if not text.strip():
        return "empty reply"
    m = BAD_OUTPUT.search(text[:400])
    return m.group(0).strip() if m else ""


# ---- patience: wait while the device works, give up only when it goes silent ----------------------
class DeviceSilent(ReadTimeout):
    """The device stopped sending data for longer than the idle limit while a command was running."""


class DeviceTooSlow(ReadTimeout):
    """The device kept sending, but one device took longer than the safety ceiling (COMMAND_TIMEOUT)."""


class LoginPacer:
    """Spaces new SSH logins at least `spacing` seconds apart across all worker threads, so a job does not
    start dozens of logins in the same second (busy devices, full VTY lines and the AAA / RADIUS server behind
    the devices then answer late or reject). When the parallel-session limit is the bottleneck it costs nothing."""

    def __init__(self):
        self._lock = threading.Lock()
        self._next = 0.0
        self.override = None                   # the job's second pass uses a wider spacing

    def wait(self, spacing=None):
        spacing = self.override if self.override is not None else (
            settings.LOGIN_SPACING if spacing is None else spacing)
        if spacing <= 0:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + spacing
        if slot > now:
            time.sleep(slot - now)

    @contextmanager
    def spacing(self, seconds):
        self.override = seconds
        try:
            yield
        finally:
            self.override = None


LOGIN_PACER = LoginPacer()


@contextmanager
def watch_silence(conn, idle, what="the command"):
    """While active, a read that gets no data for `idle` seconds raises DeviceSilent.

    Netmiko's own read loop (send_command -> read_until_pattern -> read_channel) keeps its prompt detection and
    output cleaning; only the moment of giving up changes: from "N seconds after the command started" to
    "N seconds after the device last sent anything". A slow but working device is never cut off."""
    original = conn.read_channel
    state = {"last": time.monotonic(), "bytes": 0}

    def read_channel():
        data = original()
        now = time.monotonic()
        if data:
            state["last"] = now
            state["bytes"] += len(data)
        elif now - state["last"] > idle:
            raise DeviceSilent(f"The device sent nothing for {idle} seconds while running {what} "
                               f"({state['bytes']} characters received before that).")
        return data

    conn.read_channel = read_channel
    try:
        yield state
    finally:
        try:
            del conn.read_channel              # back to the class method
        except AttributeError:
            conn.read_channel = original


def probe_tcp(host, port, timeout=5):
    """Explain a failed SSH connect: is the TCP port open, refused, or silent (filtered/unreachable)?"""
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return (f"TCP port {port} is open but SSH did not answer in time (slow/old device, VTY lines full, or "
                "slow AAA login). Try DBMS_SSH_TIMEOUT=60 and DBMS_SLOW_DEVICES=1")
    except ConnectionRefusedError:
        return f"TCP port {port} refused: SSH is not enabled on the device, or the port is wrong"
    except (socket.timeout, TimeoutError):
        return f"No reply on TCP port {port}: firewall/ACL blocking this server, routing problem, or wrong IP"
    except OSError as e:
        return f"Cannot reach {host}:{port} ({e.strerror or e})"


_TAIL = 4096                 # chars of the latest screen searched for --More-- and the prompt


# Limit decoded SSH traffic before the driver or pager can retain it. This
# budget covers active commands in this process, not all memory used by Python.
COMMAND_BYTES = 128 * 1024 * 1024
ACTIVE_BYTES = 512 * 1024 * 1024
_active_bytes = 0
_output_lock = threading.Lock()


class OutputLimitExceeded(ValueError):
    """The current SSH session cannot safely retain more response data."""


@contextmanager
def output_budget():
    """Reserve decoded bytes until the active command returns or raises."""
    global _active_bytes
    held = 0

    def reserve(data):
        global _active_bytes
        nonlocal held
        amount = len(data.encode("utf-8"))
        with _output_lock:
            if held + amount > COMMAND_BYTES:
                raise OutputLimitExceeded("SSH command output limit exceeded. Partial output discarded.")
            if _active_bytes + amount > ACTIVE_BYTES:
                raise OutputLimitExceeded("Concurrent SSH output limit exceeded. Retry with fewer workers.")
            held += amount
            _active_bytes += amount

    try:
        yield reserve
    finally:
        with _output_lock:
            _active_bytes -= held


@contextmanager
def _bounded_reads(conn):
    # Netmiko SSHChannel.read_channel drains multiple read_buffer calls.
    # Charge each socket chunk before the drain loop concatenates it.
    channel = getattr(conn, "channel", None)
    if callable(getattr(channel, "read_buffer", None)):
        target, method = channel, "read_buffer"
    else:
        target, method = conn, "read_channel"
    original = getattr(target, method)
    with output_budget() as reserve:
        def bounded():
            chunk = original()
            if chunk:
                reserve(chunk)
            return chunk

        setattr(target, method, bounded)
        try:
            yield
        finally:
            setattr(target, method, original)


def read_paged(conn, cmd, timeout=120, idle=None):
    """Read to the complete prompt observed in the current vendor/CLI mode."""
    with _bounded_reads(conn):
        return _read_pages(conn, cmd, timeout, idle)


def _read_pages(conn, cmd, timeout, idle):
    # Netmiko can shorten base_prompt and drop delimiters. Capture the
    # complete prompt after privilege transitions, before sending the command.
    discover = getattr(conn, "find_prompt", None)
    if discover:
        prompt = ANSI.sub("", discover()).rstrip(" \t")
        if len(prompt) < 2 or not prompt.endswith(("#", ">", "$", "]", "%")) or "\n" in prompt or "\r" in prompt:
            raise ValueError("Could not establish a complete SSH prompt.")
        prompts = {prompt}
    else:
        base = conn.base_prompt.strip()
        prompts = {base + suffix for suffix in ("#", " #", ">", "$")} if base else set()
    conn.clear_buffer()
    conn.write_channel(cmd + conn.RETURN)
    pages, chunks = StringIO(), StringIO()
    tail, received = "", 0
    candidate = False

    def page_text():
        raw = chunks.getvalue()
        if pages.tell():
            raw = _PAGE_ERASE.sub("", raw, count=1)
        return ANSI.sub("", raw)

    start = last_data = time.monotonic()
    while True:
        now = time.monotonic()
        if now - start > timeout:
            raise DeviceTooSlow(f"The device was still sending after {timeout} seconds while running '{cmd}'")
        if idle and now - last_data > idle:
            raise DeviceSilent(f"The device sent nothing for {idle} seconds while running '{cmd}' "
                               f"({received} characters received before that).")
        new = conn.read_channel()
        if not new:
            if candidate:
                break
            time.sleep(0.05)                                           # wait only when nothing arrived
            continue
        candidate = False
        chunks.write(new)
        received += len(new)
        tail = (tail + new)[-_TAIL:]
        last_data = time.monotonic()
        clean_tail = ANSI.sub("", tail)
        hits = list(MORE.finditer(clean_tail))
        if hits and not clean_tail[hits[-1].end():].strip(" \r\n\x08"):     # marker is the last thing on screen
            # Truncate only the marker that triggered the key press. A
            # configuration banner may legitimately contain the same text.
            marker = clean_tail[hits[-1].start():]
            page = page_text()
            if not page.endswith(marker):
                raise ValueError("Ambiguous SSH pager. Partial output discarded.")
            pages.write(page[:-len(marker)].rstrip(" \t"))
            chunks = StringIO()
            conn.write_channel(" ")
            tail = ""
            continue
        # A chunk boundary may fall just after a prompt-looking prefix.
        # Require a complete final line and a quiet follow-up read.
        normalized = clean_tail.replace("\r", "\n").rstrip("\n")
        candidate = "\n" in normalized and normalized.rsplit("\n", 1)[1].rstrip(" \t") in prompts
        if candidate:
            time.sleep(min(0.05, idle / 2) if idle else 0.05)

    last_page = page_text()
    if pages.tell() and last_page.strip() in prompts:
        raise ValueError("Incomplete SSH response after pager. Partial output discarded.")
    pages.write(last_page)
    buf = pages.getvalue()
    body, sep, ending = buf.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").rpartition("\n")
    if not sep or ending.rstrip(" \t") not in prompts:
        raise ValueError("Incomplete SSH response. No configuration saved.")
    first, _, rest = body.lstrip("\n").partition("\n")
    if first == cmd or any(first.startswith(p) and first[len(p):].strip() == cmd for p in prompts):
        body = rest
    if not body.strip():
        raise ValueError("Empty SSH response. No configuration saved.")
    return body.strip("\n")


# ---- Which commands may be sent to a device: the allow-list is a domain rule ----------------------
from domain.devices.command_policy import command_problem  # noqa: E402,F401  (re-exported for callers)


class CiscoIOSNoWidthSSH(CiscoIosSSH):
    """Cisco IOS SSH session setup without the optional terminal-width command.

    Some IOS-like devices do not echo/respond to `terminal width 511`, which makes
    Netmiko's stock preparation time out. We retain channel synchronization and
    prompt discovery, but skip only that optional terminal-width step.
    """
    def session_preparation(self):
        self._test_channel_read()
        self.set_base_prompt()


class FortinetReadOnlySSH(FortinetSSH):
    """FortiOS session that never changes the device's configuration.

    Netmiko's FortinetSSH turns paging off by WRITING the configuration - "config system console / set output
    standard / end" (inside "config global" with VDOMs) - and writes "set output more" back on logout. Every
    backup was then two configuration changes on the FortiGate (change log, HA sync, FortiManager revisions,
    "Changes to review" entries for VAULT's own user), needed a read-write admin profile, and left the console
    changed when a session broke in between. Here nothing is configured: the output is read page by page
    (vendor "fortinet" is paged=True: read_paged presses space at --More--)."""

    def session_preparation(self):
        data = self._test_channel_read(pattern=f"to accept|{self.prompt_pattern}")
        if "to accept" in data:                     # post-login banner: "(Press 'a' to accept)"
            self.write_channel("a" + self.RETURN)
            self._test_channel_read(pattern=self.prompt_pattern)
        self.set_base_prompt()
        # cleanup() writes "set output more" back only when the original mode was "more": never, here
        self._vdoms, self._os_version = False, ""
        self._original_output_mode = self._output_mode = "unchanged"

    def disable_paging(self, *args, **kwargs):
        return ""


# Netmiko drivers replaced by a VAULT class whose session setup sends nothing that changes the device
_READ_ONLY_DRIVERS = {"cisco_ios": CiscoIOSNoWidthSSH, "fortinet": FortinetReadOnlySSH}


def connect_with_retry(params, attempts=3):
    """Open the SSH session; retry a dropped handshake, and give a slow login a second, more patient try.

    A timeout (slow device, busy AAA / RADIUS login) is retried ONCE, with DOUBLE the connect / login time.
    A dropped handshake (EOF, reset) is retried up to `attempts` times. Avoids unsupported Netmiko kwargs.
    """
    last_error = None
    slow = (socket.timeout, TimeoutError, NetmikoTimeoutException, ReadTimeout)
    retryable = (EOFError, ConnectionResetError) + slow
    params = dict(params)
    for attempt in range(attempts):
        try:
            LOGIN_PACER.wait()                 # space new logins out across all workers
            driver_class = _READ_ONLY_DRIVERS.get(params.get("device_type"))
            if driver_class is not None:
                # Netmiko does not accept `session_preparation=False` as a connection
                # argument. Instantiate the VAULT subclass instead.
                own_params = dict(params)
                own_params.pop("device_type", None)
                return driver_class(**own_params)
            return ConnectHandler(**params)
        except retryable as exc:
            if _is_host_key_mismatch(exc):
                raise
            last_error = exc
            if attempt + 1 >= attempts or (isinstance(exc, slow) and attempt >= 1):
                raise
            if isinstance(exc, slow):
                for key in ("conn_timeout", "auth_timeout", "banner_timeout", "blocking_timeout"):
                    if params.get(key):
                        params[key] = params[key] * 2
                logger.warning("Slow SSH login to %s; trying once more with %ss", params.get("host", "device"),
                               params.get("auth_timeout"))
            else:
                logger.warning("Transient SSH handshake disconnect to %s (attempt %s/%s); retrying",
                               params.get("host", "device"), attempt + 1, attempts)
            time.sleep(1.0 * (attempt + 1))
    raise last_error

def _is_rejection(exc):
    return isinstance(exc, NetmikoAuthenticationException) and not _is_host_key_mismatch(exc)


def _login(params, login_guard, username):
    """Open the session; a job's LoginGuard (domain/backups/login_guard.py) limits rejected logins per username."""
    if login_guard is None:
        return connect_with_retry(params)
    with login_guard.login(username, _is_rejection):
        return connect_with_retry(params)


_KNOWN_HOSTS_LOCK = threading.RLock()
_DEVICE_HOSTKEY_LOCKS = {}
_DEVICE_HOSTKEY_LOCKS_GUARD = threading.Lock()


@contextmanager
def _cross_process_file_lock(lock_path, timeout=60):
    """Lock one device's host-key file across threads and processes (Windows/Linux)."""
    lock_path = Path(lock_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _DEVICE_HOSTKEY_LOCKS_GUARD:
        thread_lock = _DEVICE_HOSTKEY_LOCKS.setdefault(str(lock_path.resolve()), threading.RLock())
    acquired = thread_lock.acquire(timeout=timeout)
    if not acquired:
        raise TimeoutError(f"Timed out waiting for SSH host-key lock: {lock_path.name}")
    stream = None
    try:
        stream = open(lock_path, "a+b")
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            deadline = time.monotonic() + timeout
            while True:
                try:
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for SSH host-key lock: {lock_path.name}")
                    time.sleep(0.1)
        else:
            import fcntl
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for SSH host-key lock: {lock_path.name}")
                    time.sleep(0.1)
        try:
            yield
        finally:
            if os.name == "nt":
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
    finally:
        if stream is not None:
            stream.close()
        thread_lock.release()


def _atomic_write_text(target, text):
    """Write text to `target` through a temp file + rename, so readers never see a half-written file."""
    target = Path(target)
    fd, temp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, target)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def device_known_hosts_path(device, connect_host):
    """Return a unique, stable host-key file for this device and endpoint."""
    port = int(device.port or 22)
    identity = f"device={device.id}|host={str(connect_host).strip().lower()}|port={port}"
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    root = Path(settings.DATA_DIR) / "hostkeys"
    return root / f"device-{digest}.known_hosts"


def _strict_host_key(target):
    """Only a genuinely new endpoint can use trust on first use. Called under its file lock."""
    try:
        target.lstat()
    except FileNotFoundError:
        if not any(p.name.startswith(target.name + ".corrupt-") for p in target.parent.iterdir()):
            return False
    else:
        if not target.is_symlink():
            repair_known_hosts_file(target)
            if _has_pinned_host_key(target):
                return True
    raise ValueError(f"Missing or invalid pinned SSH host key in {target.name}. "
                     "Verify the device fingerprint and restore a trusted key in data/hostkeys/ before retrying.")


def repair_known_hosts_file(path=None):
    """Quarantine malformed known_hosts lines while preserving every valid host key.

    This is a format repair only: it does NOT trust, replace, or silently accept a new
    key for a host that already has a valid saved key. Malformed lines are copied to a
    timestamped .corrupt file for inspection before the clean file is atomically replaced.
    """
    target = Path(path or settings.SSH_KNOWN_HOSTS)
    with _KNOWN_HOSTS_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.touch()
            return {"valid": 0, "quarantined": 0, "quarantine_file": None}

        try:
            original = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            raise RuntimeError(f"Cannot read SSH known_hosts file {target}: {exc}") from exc

        valid_lines, bad_lines = [], []
        for line_number, line in enumerate(original, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                valid_lines.append(line)
                continue
            try:
                entry = HostKeyEntry.from_line(stripped, line_number)
                if entry is None:
                    raise ValueError("Unrecognized known_hosts entry")
                valid_lines.append(line)
            except Exception as exc:
                bad_lines.append(f"# Original line {line_number}; quarantined: {type(exc).__name__}: {exc}")
                bad_lines.append(line)

        quarantine_path = None
        if bad_lines:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            quarantine = target.with_name(target.name + f".corrupt-{stamp}")
            # Exclusive create prevents overwriting a previous quarantine file.
            suffix = 1
            while quarantine.exists():
                quarantine = target.with_name(target.name + f".corrupt-{stamp}-{suffix}")
                suffix += 1
            quarantine.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")
            quarantine_path = str(quarantine)

            _atomic_write_text(target, "\n".join(valid_lines) + "\n" if valid_lines else "")
            logger.warning("Quarantined %s malformed SSH known_hosts line(s) from %s to %s; "
                           "valid host keys were preserved", len(bad_lines) // 2, target, quarantine)

        return {"valid": len(valid_lines), "quarantined": len(bad_lines) // 2,
                "quarantine_file": quarantine_path}


def _has_pinned_host_key(path):
    """True when `path` already holds at least one valid SSH host key entry."""
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise ValueError(f"Cannot read pinned SSH host key file {Path(path).name}") from exc
    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            if HostKeyEntry.from_line(stripped, line_number) is not None:
                return True
        except Exception:
            continue
    return False


def _remember_host_key(conn, host_key_file):
    """Atomically persist a first-seen key to this device's isolated file only."""
    target = Path(host_key_file)
    # A failed save must leave a visible, untrusted file that blocks subsequent attempts.
    target.touch(exist_ok=False)
    fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    os.close(fd)
    try:
        conn.remote_conn_pre.save_host_keys(tmp_name)
        if not _has_pinned_host_key(tmp_name):
            raise ValueError("SSH client did not save a usable host key")
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        # Do not turn a successful read-only SSH session into a backup failure merely
        # because persistence failed; log loudly so the operator can fix permissions.
        raise


@dataclass
class Session:
    """An open, privileged, non-paging SSH session (open_session)."""
    conn: object
    vendor: object
    driver: str


@contextmanager
def open_session(device, approved_ip=None, login_guard=None):
    """Log in over SSH with every safety check of a backup: the address is resolved and vetted once by netguard
    (no second DNS lookup), the device's pinned host key is used, privileged mode is entered and paging is off."""
    vendor = get_vendor(device.device_type)
    connect_ip = approved_ip or resolve_allowed_host(device.ip)
    if not connect_ip:
        raise ValueError("Device IP/hostname could not be resolved or is a non-routable special-use address")
    timeout = settings.SSH_TIMEOUT
    # Netmiko needs the canonical device type: an alias such as "cisco_xe" would fail there.
    canonical_type = ALIASES.get(device.device_type, device.device_type)
    driver = vendor.driver or canonical_type
    # Connect to the exact address resolved and validated by netguard. Do not
    # resolve the hostname a second time inside Paramiko (DNS-rebinding protection).
    params = dict(device_type=driver, host=connect_ip, username=device.username,
                  password=crypto.decrypt(device.password), port=device.port or 22, conn_timeout=timeout,
                  auth_timeout=timeout, banner_timeout=timeout + 5, blocking_timeout=timeout)
    # Cisco IOS sessions use CiscoIOSNoWidthSSH in connect_with_retry(), which skips
    # only Netmiko's optional terminal-width command. Never pass session_preparation as
    # a constructor keyword; Netmiko BaseConnection does not support that argument.
    if settings.SLOW_DEVICES:
        params.update(fast_cli=False, global_delay_factor=2)
    hostkey_file = None
    hostkey_lock_file = None
    policy = getattr(settings, "SSH_ENROLLMENT", "compat")
    if not settings.SSH_HOSTKEY_CHECK:
        # A legacy opt-out cannot discard earlier trust decisions.
        target = device_known_hosts_path(device, connect_ip)
        if policy != "compat" or host_trust.has_trust_state(target, device.id):
            raise host_trust.TrustError("SSH verification is required. Enable DBMS_SSH_HOSTKEY_CHECK.")
    if settings.SSH_HOSTKEY_CHECK:
        # Isolate each device/endpoint. A truncated key for one device can no longer
        # break Paramiko while it loads another device's host keys.
        hostkey_file = device_known_hosts_path(device, connect_ip)
        hostkey_lock_file = hostkey_file.with_suffix(hostkey_file.suffix + ".lock")
    secret = crypto.decrypt(device.secret)
    if secret:
        params["secret"] = secret

    if hostkey_file is not None:
        # Take both locks in the same order as enrollment, including DNS devices with multiple IPs.
        manifest = host_trust.manifest_path(hostkey_file.parent, device.id)
        with _cross_process_file_lock(Path(str(manifest) + ".lock")), \
                _cross_process_file_lock(hostkey_lock_file):
            try:
                label = host_trust.host_label(connect_ip, params["port"])
                pinned = host_trust.verify_policy(hostkey_file, device.id, label, policy, _strict_host_key)
                if pinned:
                    host_trust.mark_seen(hostkey_file, _atomic_write_text)
            except host_trust.TrustError:
                raise
            except (OSError, RuntimeError, ValueError):
                raise host_trust.TrustError("SSH pin unavailable or invalid. Preserve data/hostkeys/ and inspect "
                                            "with ssh_host_key show before retrying.") from None
            params.update(ssh_strict=pinned, alt_host_keys=pinned, alt_key_file=str(hostkey_file))
            try:
                conn = _login(params, login_guard, device.username)
            except Exception as exc:
                if _is_host_key_mismatch(exc):
                    raise host_trust.TrustError(CHANGED_HOST_KEY) from exc
                raise
            if not pinned:
                try:
                    _remember_host_key(conn, hostkey_file)
                    host_trust.mark_seen(hostkey_file, _atomic_write_text)
                    logger.info("SSH first-use pin stored for device %s. Independent approval pending.", device.id)
                except Exception as exc:
                    try:
                        conn.disconnect()
                    finally:
                        raise host_trust.TrustError("Could not persist SSH host key. Inspect data/hostkeys/ and "
                                                   "verify the device fingerprint before retrying.") from exc
    else:
        conn = _login(params, login_guard, device.username)

    with conn:
        if driver == "cisco_ios":
            conn.set_base_prompt()
        if secret:
            conn.enable()
        elif vendor.enable and not conn.check_enable_mode():
            try:
                conn.enable()
            except Exception:
                raise ValueError("Logged in without privilege 15 (prompt ends with '>'). Enter the Enable "
                                 "secret for this device, or give the SSH user privilege level 15")
        if driver == "cisco_ios":
            try:
                with _bounded_reads(conn):
                    conn.send_command("terminal length 0", read_timeout=min(timeout, 15))
            except OutputLimitExceeded:
                raise
            except Exception as exc:
                # Paging-aware profiles can still read --More--; do not fail a backup
                # solely because a platform variant rejects the optional terminal command.
                logger.debug("Could not disable paging on %s: %s", device.ip, exc)
        yield Session(conn, vendor, driver)


def run_command(session, cmd, command_timeout=None, idle=None):
    """Output of one read-only command on an open session. Checked here as well as by the caller: this is the
    last step before text reaches the device CLI, so no future caller can skip the read-only guard."""
    if problem := command_problem(cmd):
        raise ValueError(f"Command blocked by safety guard: {problem}")
    conn, vendor = session.conn, session.vendor
    # Patient read: the ceiling is long (default 1 hour); what really ends a stuck session is silence.
    command_timeout = int(command_timeout or settings.COMMAND_TIMEOUT)
    idle = int(idle or settings.COMMAND_IDLE_SECONDS)
    if vendor.paged:
        return read_paged(conn, cmd, timeout=command_timeout, idle=idle)
    with _bounded_reads(conn), watch_silence(conn, idle, f"'{cmd}'"):
        try:
            return conn.send_command(cmd, read_timeout=command_timeout)
        except DeviceSilent:
            raise
        except ReadTimeout as exc:     # Netmiko's own ceiling: data kept coming for the whole time
            raise DeviceTooSlow(f"The device was still sending after {command_timeout} seconds "
                                f"while running '{cmd}'") from exc


def fetch_config(device, approved_ip=None, login_guard=None):
    """Log in over SSH, run the read-only backup command and return the config."""
    vendor = get_vendor(device.device_type)
    cmd = (device.command or vendor.cmd or "").strip()
    if not cmd:
        raise ValueError("No backup command set for this device type")
    if problem := command_problem(cmd):
        raise ValueError(f"Backup command blocked by safety guard: {problem}")
    with open_session(device, approved_ip, login_guard) as session:
        conn = session.conn
        config = run_command(session, cmd)
        if bad := cli_error(config):
            raise ValueError(f"Device rejected the backup command '{cmd}': {bad}")
        if vendor.group == "Cisco":
            size_m = re.search(r"Current configuration\s*:\s*(\d+)\s+bytes", config, re.I)
            if size_m:
                size_bytes = int(size_m.group(1))
                if size_bytes == 0 or (
                    size_bytes <= 100
                    and not re.search(r"(?im)^\s*(?:hostname|interface|version)\s+", config)
                ):
                    raise ValueError(
                        f"Device returned an empty {size_bytes}-byte running-config (check privilege level 15)"
                    )
        hostname = None
        if vendor.name and (m := re.search(vendor.name, config)):
            hostname = m.group(1)
        elif vendor.name_cmd:
            # MikroTik identity print can wrap a multi-character value when the
            # terminal width is narrow (for example A\n h\n s\n a\n n).
            # RouterOS :put [/system identity get name] returns the value directly.
            try:
                with _bounded_reads(conn):
                    identity_output = conn.send_command(vendor.name_cmd, read_timeout=15)
            except OutputLimitExceeded:
                raise
            except Exception as exc:
                logger.debug("Could not read hostname via %s on %s: %s", vendor.name_cmd, device.ip, exc)
                identity_output = ""
            identity_lines = [line.strip() for line in ANSI.sub("", identity_output).replace("\r", "").splitlines()
                              if line.strip()]
            if identity_lines:
                # Ignore an echoed command if a device/driver includes it in the reply.
                identity_lines = [line for line in identity_lines if line.strip() != vendor.name_cmd]
                if identity_lines:
                    hostname = identity_lines[-1].strip().strip('"\'')
        prompt = conn.base_prompt if re.fullmatch(r"[\w.\-]{1,64}", conn.base_prompt or "") else ""
    return FetchedConfig(config, hostname, prompt)


CHANGED_HOST_KEY = ("SSH host key CHANGED or a different key type was offered. Login stopped. Preserve "
                    "data/hostkeys/. Ask the server administrator to inspect ssh_host_key show and verify the "
                    "fingerprint independently before a planned rotation.")


def _is_host_key_mismatch(exc):
    # Netmiko may wrap a Paramiko host-key refusal in a timeout or authentication error.
    for _ in range(5):
        if exc is None:
            break
        text = str(exc).lower()
        if ("BadHostKeyException" in type(exc).__name__ or "not found in known_hosts" in text
                or ("does not match" in text and ("host key" in text or "hostkey" in text))):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def failure_kind(exc):
    """How a failed backup is handled afterwards (docs/architecture/BACKUP_RELIABILITY.md):
    "auth"      login rejected: tried once more (an overloaded AAA / RADIUS server can reject), never in a loop
    "permanent" needs a person (host key changed, command rejected, no privilege, old SSH algorithms ...)
    "transient" anything else (timeouts, silence, dropped sessions, busy device): retried automatically"""
    if isinstance(exc, host_trust.TrustError) or _is_host_key_mismatch(exc):
        return "permanent"
    if isinstance(exc, NetmikoAuthenticationException):
        return "auth"
    if isinstance(exc, LoginBlocked):          # the username was rejected too often in this job: needs a person
        return "permanent"
    text = str(exc)
    if re.search(r"(?i)no acceptable (kex|host key|cipher|mac)|incompatible ssh peer", text):
        return "permanent"
    if isinstance(exc, ValueError):            # raised by VAULT itself: command rejected / blocked, no privilege
        return "permanent"
    return "transient"


def explain_failure(exc, device):
    """Turn any exception from fetch_config into one short, helpful sentence."""
    if isinstance(exc, (host_trust.TrustError, OutputLimitExceeded)):
        return str(exc)
    if _is_host_key_mismatch(exc):
        return CHANGED_HOST_KEY
    if isinstance(exc, NetmikoAuthenticationException):
        return ("Login failed: the device rejected the username or password. Nothing was saved. If the saved login "
                "is right, the device's AAA / RADIUS server may have been busy: VAULT tries once more automatically.")
    if isinstance(exc, LoginBlocked):
        return str(exc)
    text = str(exc).strip()
    first_line = text.splitlines()[0] if text else ""
    if isinstance(exc, DeviceSilent):
        return (f"{first_line} VAULT stopped waiting; the partial output was discarded and nothing was saved. "
                "It is tried again automatically. (Wait longer with DBMS_COMMAND_IDLE_SECONDS.)")
    if isinstance(exc, DeviceTooSlow):
        return (f"{first_line}, the limit for one device. Nothing was saved; it is tried again automatically. "
                "Raise DBMS_COMMAND_TIMEOUT if this device really needs longer.")
    if isinstance(exc, ReadTimeout):
        return ("The device did not answer a command in time (read timed out). Nothing was saved; it is tried "
                "again automatically.")
    if isinstance(exc, NetmikoTimeoutException):
        # Netmiko reports a failed SSH negotiation (e.g. no common key-exchange) as "No existing session"
        if "No existing session" in text:
            return f"SSH negotiation failed; the device may only offer old SSH algorithms. {PARAMIKO_HINT}"
        # probe only an address netguard allows: a hostname that now resolves elsewhere (loopback, an address
        # outside DBMS_ALLOWED_NETWORKS) must not be connected to just to explain the failure
        target = resolve_allowed_host(device.ip)
        reach = probe_tcp(target, device.port or 22) if target else "the address is not allowed or does not resolve"
        return f"SSH connection failed: {reach} [{first_line[:120] or 'no detail'}]"
    if isinstance(exc, (EOFError, ConnectionResetError)) or re.search(r"(?i)socket is closed|connection (reset|closed)", text):
        return ("The SSH session was closed by the device before the backup finished. The partial output was "
                "discarded and nothing was saved; it is tried again automatically. If it keeps happening, check "
                "the VTY limits and idle timeouts on the device.")
    logger.exception("Backup of %s failed", device.ip)
    if re.search(r"(?i)no acceptable (kex|host key|cipher|mac)|incompatible ssh peer", text):
        return f"SSH algorithm mismatch. {PARAMIKO_HINT}"
    return first_line[:300] or type(exc).__name__
