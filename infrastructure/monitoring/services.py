"""Monitoring - business layer: ICMP ping (one device or many), the ping API answer and the background monitor.

The ping itself is an integration with the operating system (the `ping` command); the inventory comes from
infrastructure.devices.queries.
"""
import ipaddress
import platform
import shutil
import sys
import re
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from django.utils import timezone

from infrastructure.devices import queries as devices
from domain.devices.vendors import HOSTRX

from infrastructure.monitoring.cache_keys import FAILS_KEY, LATEST_KEY
from infrastructure.monitoring.models import PingHistory

IS_WIN = platform.system() == "Windows"
_CACHE_LOCK = threading.Lock()


def _valid_ping_target(ip):
    if HOSTRX.match(ip):
        return True
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def ping_host(ip, timeout_ms=None, attempts=None):
    """Check one device with ICMP. Returns {'up': bool, 'ms': float | None}.

    ICMP is the pre-check for automatic backup: an offline result prevents an SSH
    attempt for this cycle. The monitor and reconnect queue keep checking later, so a
    temporarily powered-off device is not permanently skipped.
    """
    if not _valid_ping_target(ip):
        return {"up": False, "ms": None}
    from django.conf import settings
    timeout_ms = max(250, min(int(getattr(settings, "PING_TIMEOUT_MS", 2000) if timeout_ms is None else timeout_ms), 5000))
    attempts = max(1, min(int(getattr(settings, "PING_ATTEMPTS", 2) if attempts is None else attempts), 3))
    kwargs = {"creationflags": 0x08000000} if IS_WIN else {}  # suppress Windows console flash
    for attempt in range(attempts):
        cmd = (["ping", "-n", "1", "-w", str(timeout_ms), ip] if IS_WIN else
               ["ping", "-n", "-c", "1", "-W", str(max(1, (timeout_ms + 999) // 1000)), ip])
        try:
            completed = subprocess.run(cmd, capture_output=True, text=True,
                                       timeout=(timeout_ms / 1000) + 2, **kwargs)
            output = (completed.stdout or "") + "\n" + (completed.stderr or "")
            rc = completed.returncode
        except (OSError, subprocess.SubprocessError):
            output, rc = "", 1
        # Windows may return exit code 0 for some unreachable responses; require TTL/HLIM (or timed IPv6 reply).
        low = output.lower()
        time_match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.I)
        if "ttl=" in low or "hlim=" in low or (IS_WIN and ":" in ip and rc == 0 and time_match):
            return {"up": True, "ms": float(time_match.group(1)) if time_match else None}
        if attempt + 1 < attempts:
            import time
            time.sleep(0.15)
    return {"up": False, "ms": None}


FPING_CHUNK = 1000       # targets per fping process
FPING_PARALLEL = 8       # fping processes at once (each sends to its targets at fping's own pace)
_ALIVE = re.compile(r"^(\S+) is alive(?: \(([\d.]+) ms\))?")


def _fping_chunk(exe, targets, timeout_ms, attempts):
    """{target: {up, ms}} for one fping run, or None when fping failed (the caller then uses ping)."""
    cmd = [exe, "-e", "-t", str(timeout_ms), "-r", str(attempts - 1)]
    try:
        done = subprocess.run(cmd, input="\n".join(targets), capture_output=True, text=True,
                              timeout=len(targets) * 0.05 + attempts * timeout_ms / 1000 + 30)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode not in (0, 1, 2):   # 0 all alive, 1 some unreachable, 2 a name did not resolve
        return None
    out = {}
    for line in (done.stdout or "").splitlines():
        match = _ALIVE.match(line.strip())
        if match:
            out[match.group(1)] = {"up": True, "ms": float(match.group(2)) if match.group(2) else None}
    return out


def _fping_many(ips, timeout_ms=None, attempts=None):
    """Ping a big list with fping (a handful of processes) instead of one `ping` process per device:
    with 20,000 devices that is 20,000 processes per sweep otherwise. None = fping not usable here."""
    exe = None if IS_WIN else shutil.which("fping")
    if not exe:
        return None
    from django.conf import settings
    timeout_ms = max(250, min(int(getattr(settings, "PING_TIMEOUT_MS", 2000) if timeout_ms is None else timeout_ms), 5000))
    attempts = max(1, min(int(getattr(settings, "PING_ATTEMPTS", 2) if attempts is None else attempts), 3))
    targets = list(dict.fromkeys(ip for ip in ips if _valid_ping_target(ip)))
    chunks = [targets[i:i + FPING_CHUNK] for i in range(0, len(targets), FPING_CHUNK)]
    alive = {}
    if chunks:
        with ThreadPoolExecutor(max_workers=min(FPING_PARALLEL, len(chunks)), thread_name_prefix="dbms-fping") as pool:
            for part in pool.map(lambda c: _fping_chunk(exe, c, timeout_ms, attempts), chunks):
                if part is None:
                    return None
                alive.update(part)
    down = {"up": False, "ms": None}
    return [dict(alive.get(ip, down)) for ip in ips]


def _ping_targets(targets, recheck=True, timeout_ms=None, attempts=None):
    """Ping vetted targets (already checked or pinned by netguard) and preserve their order."""
    if not targets:
        return []
    import time
    from django.conf import settings
    # A 500-device inventory is checked in parallel, but never launches one process
    # per device. 64 workers keeps the worst-case offline scan bounded on an 8-core host.
    # Scale with the inventory: 1000 devices get 63 parallel pings (one sweep of 1000 mostly-offline hosts
    # then takes about 2 minutes instead of 7), small inventories keep the configured value.
    # Big inventories use fping when it is installed (deploy/install.sh installs it).
    if len(targets) >= 50:
        results = _fping_many(targets, timeout_ms=timeout_ms, attempts=attempts)
        if results is not None:
            if recheck:
                failed = [i for i, r in enumerate(results) if not r["up"]]
                if failed:
                    if len(failed) > max(5, len(targets) * 0.4):
                        time.sleep(3)
                    again = _fping_many([targets[i] for i in failed], timeout_ms=timeout_ms, attempts=attempts) or []
                    for i, r in zip(failed, again):
                        if r["up"]:
                            results[i] = r
            return results
    configured = int(getattr(settings, "PING_WORKERS", 20))
    workers = max(1, min(max(configured, -(-len(targets) // 16)), 64, len(targets)))
    probe = lambda target: ping_host(target, timeout_ms=timeout_ms, attempts=attempts)
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dbms-ping") as pool:
        results = list(pool.map(probe, targets))
        if recheck:
            failed = [i for i, r in enumerate(results) if not r["up"]]
            if failed:
                if len(failed) > max(5, len(targets) * 0.4):
                    time.sleep(3)
                for i, again in zip(failed, pool.map(probe, [targets[i] for i in failed])):
                    if again["up"]:
                        results[i] = again
    return results


def ping_many(ips, recheck=True, timeout_ms=None, attempts=None):
    """Ping a list of hosts concurrently with a bounded worker pool; preserve input order.

    recheck=True gives every host that failed the first round a second chance. A burst of lost
    ICMP replies (busy server, Wi-Fi/LAN hiccup) used to show up as a sudden drop of the
    "Devices online" graph to 10-50%. If more than 40% fail at once the problem is most likely on
    the monitoring side, so we wait a few seconds before the second round.
    """
    if not ips:
        return []
    from core.netguard import resolve_ping_target
    targets = [resolve_ping_target(ip) for ip in ips]
    allowed_targets = [t for t in targets if t is not None]
    checked = iter(_ping_targets(allowed_targets, recheck, timeout_ms=timeout_ms, attempts=attempts)
                   if allowed_targets else [])
    return [next(checked) if t is not None else {"up": False, "ms": None} for t in targets]


def _apply_ping_sample(key, result, previous, fails):
    """Apply one ping result for `key` under the 2-strike offline rule and return the stored value."""
    if result.get("up"):
        fails[key] = 0
        return result
    fails[key] = fails.get(key, 0) + 1
    before = previous.get(key)
    return before if before and before.get("up") and fails[key] < 2 else result


def _merge_live_ping_cache(live_results):
    """Fold on-demand visible-page ping results into an existing full-inventory monitor cache,
    preserving the 2-strike offline protection and never creating a partial LATEST_KEY."""
    if not live_results:
        return
    from django.conf import settings
    from django.core.cache import cache
    interval = int(getattr(settings, "PING_SECONDS", 60) or 60)
    if interval <= 0:
        return
    keep = max(180, interval * 3)
    try:
        with _CACHE_LOCK:
            previous = cache.get(LATEST_KEY)
            if not previous:
                return
            cached = dict(previous)
            fails = dict(cache.get(FAILS_KEY) or {})
            changed = False
            for key, r in live_results.items():
                if key not in cached:
                    continue
                changed = True
                cached[key] = _apply_ping_sample(key, r, cached, fails)
            if changed:
                cache.set(FAILS_KEY, fails, keep * 10)
                cache.set(LATEST_KEY, cached, keep)
    except Exception:
        pass


def ping_devices(wanted_ids=()):
    """{device id: {up, ms}} for the Ping column. No ids: the monitor's latest sweep (never sweeps the whole
    inventory on demand from a browser request). With ids: fast single-pass interactive probe."""
    if not wanted_ids:
        from django.core.cache import cache
        return cache.get(LATEST_KEY) or {}
    from django.conf import settings
    live_timeout_ms = max(250, min(int(getattr(settings, "PING_TIMEOUT_MS", 1000)), 1000))
    pairs = devices.id_ip_pairs(wanted_ids)
    results = ping_many([ip for _, ip in pairs], recheck=False, timeout_ms=live_timeout_ms, attempts=1)
    out = {str(i): r for (i, _), r in zip(pairs, results)}
    _merge_live_ping_cache(out)
    return out


def ping_monitor_tick():
    """Continuously monitor the full inventory at the configured interval (default 60s)."""
    # Prevent submitting ThreadPoolExecutor work while Python is shutting down.
    if sys.is_finalizing():
        return
    from django.conf import settings
    from django.core.cache import cache
    inventory = devices.id_ip_pairs()
    if not inventory:
        return
    raw = ping_many([ip for _, ip in inventory])
    interval = int(getattr(settings, "PING_SECONDS", 60) or 60)
    # Same rule as the Device Inventory page: a device that was online is reported offline only after
    # it failed TWO sweeps in a row, so one lost burst of ICMP replies (busy uplink, rate-limited ICMP)
    # does not make the two pages disagree.
    with _CACHE_LOCK:
        previous = cache.get(LATEST_KEY) or {}
        fails = cache.get(FAILS_KEY) or {}
        results = [_apply_ping_sample(str(device_id), r, previous, fails)
                   for (device_id, _), r in zip(inventory, raw)]
        keep = max(180, interval * 3)
        cache.set(FAILS_KEY, {str(i): fails.get(str(i), 0) for i, _ in inventory}, keep * 10)
        # The browser reads this full result instead of pinging every device on each page load.
        cache.set(LATEST_KEY, {str(i): r for (i, _), r in zip(inventory, results)}, keep)
    times = [r["ms"] for r in results if r["up"] and r["ms"] is not None]
    PingHistory.objects.create(total=len(inventory), up=sum(1 for r in results if r["up"]),
                               avg_ms=round(sum(times) / len(times), 1) if times else None)
    PingHistory.objects.filter(ts__lt=timezone.now() - timedelta(days=7)).delete()
