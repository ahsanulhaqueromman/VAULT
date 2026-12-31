"""Monitoring - business layer: ICMP ping (one device or many), the ping API answer and the background monitor.

The ping itself is an integration with the operating system (the `ping` command); the inventory comes from
infrastructure.devices.queries.
"""
import ipaddress
import logging
import platform
import shutil
import sys
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from functools import partial

from django.utils import timezone

from infrastructure.devices import queries as devices
from domain.shared.addresses import is_single_ip
from domain.devices.vendors import HOSTRX

from infrastructure.monitoring.cache_keys import DOWN_SINCE_KEY, EVENT_SEQ_KEY, EVENTS_KEY, FAILS_KEY, LATEST_KEY
from infrastructure.monitoring.models import PingHistory
from infrastructure.monitoring.ping_state import ping_cache as cache

IS_WIN = platform.system() == "Windows"
_CACHE_LOCK = threading.Lock()
LIVE_PING_TTL = 3.5      # seconds: multiple open tabs share one live probe without flooding devices
_LIVE_LOCK = threading.Lock()
_LIVE_SEM = threading.Semaphore(4)
_LIVE_RECENT = {}        # (device id, address) -> (monotonic timestamp, result)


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
        if "ttl=" in low or "hlim=" in low or (IS_WIN and rc == 0 and time_match and (":" in ip or "reply from" in low)):
            return {"up": True, "ms": float(time_match.group(1)) if time_match else None}
        if attempt + 1 < attempts:
            import time
            time.sleep(0.15)
    return {"up": False, "ms": None}


FPING_CHUNK = 1000       # targets per fping process
FPING_PARALLEL = 8       # fping processes at once (each sends to its targets at fping's own pace)
_ALIVE = re.compile(r"^(\S+) is alive(?: \(([\d.]+) ms\))?")


def _norm_ip(target):
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        return target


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
            out[_norm_ip(match.group(1))] = {"up": True, "ms": float(match.group(2)) if match.group(2) else None}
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
    targets = list(dict.fromkeys(_norm_ip(ip) for ip in ips if _valid_ping_target(ip)))
    chunks = [targets[i:i + FPING_CHUNK] for i in range(0, len(targets), FPING_CHUNK)]
    alive = {}
    if chunks:
        with ThreadPoolExecutor(max_workers=min(FPING_PARALLEL, len(chunks)), thread_name_prefix="dbms-fping") as pool:
            for part in pool.map(lambda c: _fping_chunk(exe, c, timeout_ms, attempts), chunks):
                if part is None:
                    return None
                alive.update(part)
    down = {"up": False, "ms": None}
    return [dict(alive.get(_norm_ip(ip), down)) for ip in ips]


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
    # Big inventories (and any Linux host with fping installed) run via fping instead of spawning
    # one `ping` process per device; _fping_many returns None on Windows or when fping is missing.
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
    from core.netguard import batch_policy, resolve_ping_target
    resolve = partial(resolve_ping_target, policy=batch_policy(ips))
    host_idx = [i for i, ip in enumerate(ips) if not is_single_ip(ip)]
    if len(host_idx) > 1:
        targets = [None] * len(ips)
        for i, ip in enumerate(ips):
            if is_single_ip(ip):
                targets[i] = resolve(ip)
        with ThreadPoolExecutor(max_workers=min(16, len(host_idx)), thread_name_prefix="dbms-dns") as pool:
            for i, resolved in zip(host_idx, pool.map(resolve, [ips[i] for i in host_idx])):
                targets[i] = resolved
    else:
        targets = [resolve(ip) for ip in ips]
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


@dataclass
class _PendingTransition:
    event: dict
    published: bool = False


# Delivery retries stay local. The published monitor state is shared across processes.
_PENDING = []
_PENDING_LIMIT = 4096
_BELL_LIMIT = _PENDING_LIMIT  # a recovered backlog can exceed one normal sweep
_STAGED_SAMPLE = None  # one observation whose cache writes may be incomplete
_LAST_WARNING = {}
_log = logging.getLogger("dbms")


def _warn_pending(reason):
    now = time.monotonic()
    if now - _LAST_WARNING.get(reason, -60) >= 60:
        _LAST_WARNING[reason] = now
        _log.warning("Ping transitions: %s (%d pending)", reason, len(_PENDING))


def _setting_on(key, default="1"):
    from infrastructure.scheduling.selectors import get_setting
    val = get_setting(key)
    return (val if val != "" else default) != "0"


def _device_info_map(id_keys):
    pks = [int(k) for k in id_keys if str(k).isdigit()]
    if not pks:
        return {}
    try:
        rows = devices.device_names(pks) or []
        return {str(r["id"]): {"name": r.get("name") or "", "ip": r.get("ip") or ""}
                for r in rows if isinstance(r, dict) and r.get("id") is not None}
    except Exception:
        return {}


def _publish_locked(cache, keep):
    fresh = [item for item in _PENDING if not item.published]
    if not fresh:
        return
    seq = int(cache.get(EVENT_SEQ_KEY) or 0)
    # A previous failure may have written rows without committing the sequence.
    committed = seq
    # A write can succeed before a timeout is reported. Reuse the reserved sequence on retry.
    for item in fresh:
        seq = item.event.setdefault("seq", seq + 1)
    first = fresh[0].event["seq"]
    stored = [event for event in cache.get(EVENTS_KEY) or [] if event["seq"] <= committed and event["seq"] < first]
    stored.extend(item.event for item in fresh)
    cache.set(EVENTS_KEY, stored[-_BELL_LIMIT:], max(600, keep * 2))
    cache.set(EVENT_SEQ_KEY, seq, max(86400, keep * 20))
    for item in fresh:
        item.published = True


def _send_transition(ev):
    from core.alerts import send_alert
    label = f"{ev['name']} ({ev['ip']})" if ev.get("name") and ev.get("ip") else (ev.get("ip") or ev.get("name") or ev["id"])
    if ev["kind"] == "down":
        return send_alert(f"VAULT Device Down: {label}", f"Device unreachable by ICMP ping: {label}",
                          dedup_key=f"ping:down:{ev['id']}")
    dur = f" after {ev['down_s']}s" if ev.get("down_s") is not None else ""
    return send_alert(f"VAULT Device Recovered: {label}", f"Device is reachable again{dur}: {label}",
                      dedup_key=f"ping:up:{ev['id']}", cooldown_s=60)


def _flush_transitions_locked(cache, current, keep):
    if not _PENDING:
        return
    try:
        if not _setting_on("device_down_alert"):
            _PENDING.clear()
            return
        quiet = devices.maintenance_ids()
        retry_ids = [int(item.event["id"]) for item in _PENDING if item.event.get("ip")]
        addresses = {str(i): ip for i, ip in devices.id_ip_pairs(retry_ids)} if retry_ids else {}
        _PENDING[:] = [item for item in _PENDING
                       if item.event["id"] in current and int(item.event["id"]) not in quiet
                       and (not item.event.get("ip") or addresses.get(item.event["id"]) == item.event["ip"])]
    except Exception:
        _warn_pending("settings or maintenance unavailable")
        return
    try:
        _publish_locked(cache, keep)
    except Exception:
        _warn_pending("Bell cache unavailable")
        return
    # A rejected DOWN holds its own recovery behind it, without blocking other devices.
    blocked = set()
    retry = []
    for item in _PENDING:
        device_id = item.event["id"]
        if device_id not in blocked:
            try:
                if _send_transition(item.event) is not False:
                    continue
            except Exception as exc:
                _warn_pending(f"alert sender unavailable ({type(exc).__name__})")
            blocked.add(device_id)
        retry.append(item)
    _PENDING[:] = retry
    if retry:
        _warn_pending("alert admission deferred")


def _commit_staged_locked(cache):
    """Idempotently finish a sample before using LATEST as the next observation's baseline.

    Retain the original events even if a write landed but both its reply and readback failed.
    No event is admitted twice: it is enqueued only after the complete sample is committed.
    """
    global _STAGED_SAMPLE
    if _STAGED_SAMPLE is None:
        return
    current, down_since, events, keep = _STAGED_SAMPLE
    cache.set(DOWN_SINCE_KEY, down_since, keep * 10)
    cache.set(LATEST_KEY, current, keep)
    _PENDING.extend(_PendingTransition(event) for event in events)
    _STAGED_SAMPLE = None
    if len(_PENDING) > _PENDING_LIMIT:
        del _PENDING[:-_PENDING_LIMIT]
        _warn_pending("capacity exceeded, oldest transitions discarded")


def _record_transitions_locked(cache, previous, current, keep):
    global _STAGED_SAMPLE
    from domain.monitoring.rules import ping_transitions
    down_since = cache.get(DOWN_SINCE_KEY) or {}
    flipped = [k for k, cur in current.items()
               if cur and previous.get(k) is not None and bool(cur.get("up")) != bool(previous[k].get("up"))]
    info_by_id = _device_info_map(flipped) if flipped else {}
    events, next_down_since = ping_transitions(previous, current, info_by_id, time.time(), down_since)
    _STAGED_SAMPLE = (current, next_down_since, events, keep)
    _commit_staged_locked(cache)
    _flush_transitions_locked(cache, current, keep)


def offline_notification_state():
    """Current offline-device Bell notice + recent down/recovery transitions for /api/notifications."""
    from domain.monitoring.rules import offline_notice
    with _CACHE_LOCK, cache.lock():
        seq = int(cache.get(EVENT_SEQ_KEY) or 0)
        events = cache.get(EVENTS_KEY) or []
        latest = cache.get(LATEST_KEY) or {}
    if not _setting_on("device_down_alert", "1"):
        return {"notice": None, "events": [], "sound": False, "seq": seq}
    down_ids = [k for k, r in latest.items() if r and not r.get("up")]
    quiet = devices.maintenance_ids()
    down_ids = [k for k in down_ids if int(k) not in quiet]
    info = _device_info_map(down_ids) if down_ids else {}
    down_devices = [{"id": k, "name": info[k]["name"], "ip": info[k]["ip"]}
                    for k in down_ids if k in info]
    return {
        "notice": offline_notice(down_devices),
        "events": [e for e in events if e["seq"] <= seq and int(e["id"]) not in quiet],
        "sound": _setting_on("device_down_sound", "1"),
        "seq": seq,
    }


def _merge_live_ping_cache(live_results, expected_ips=None):
    """Fold on-demand visible-page ping results into an existing full-inventory monitor cache,
    preserving the 2-strike offline protection and never creating a partial LATEST_KEY."""
    if not live_results:
        return
    from django.conf import settings
    interval = int(getattr(settings, "PING_SECONDS", 60))
    if interval <= 0:
        return
    keep = max(180, interval * 3)
    try:
        with _CACHE_LOCK, cache.lock():
            if expected_ips:
                current_ips = {str(i): ip for i, ip in devices.id_ip_pairs(list(expected_ips))}
                for key in list(live_results):
                    if current_ips.get(key) != expected_ips[key]:
                        del live_results[key]
            _commit_staged_locked(cache)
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
                prev_fails = int(fails.get(key, 0) or 0)
                cached[key] = _apply_ping_sample(key, r, cached, fails)
                if not r.get("up") and fails.get(key, 0) > max(2, prev_fails):
                    fails[key] = max(2, prev_fails)
            if changed:
                cache.set(FAILS_KEY, fails, keep * 10)
                _record_transitions_locked(cache, previous, cached, keep)
    except Exception:
        _warn_pending("live ping cache unavailable")


def ping_devices(wanted_ids=()):
    """{device id: {up, ms}} for the Ping column. No ids: the monitor's latest sweep (never sweeps the whole
    inventory on demand from a browser request). With ids: fast single-pass interactive probe with short
    per-device deduplication so multiple open tabs never flood network devices."""
    if not wanted_ids:
        return cache.get(LATEST_KEY) or {}
    wanted = devices.id_ip_pairs(list(dict.fromkeys(wanted_ids)))
    cached_out, pairs = {}, []
    if LIVE_PING_TTL > 0:
        now = time.monotonic()
        with _LIVE_LOCK:
            if len(_LIVE_RECENT) > 5000:
                cutoff = now - LIVE_PING_TTL
                for k, (ts, _) in list(_LIVE_RECENT.items()):
                    if ts <= cutoff:
                        _LIVE_RECENT.pop(k, None)
            for pair in wanted:
                key = str(pair[0])
                hit = _LIVE_RECENT.get(pair)
                if hit and (now - hit[0]) < LIVE_PING_TTL:
                    cached_out[key] = dict(hit[1])
                else:
                    pairs.append(pair)
    else:
        pairs = wanted
    fresh_out = {}
    if pairs:
        from django.conf import settings
        live_timeout_ms = max(250, min(int(getattr(settings, "PING_TIMEOUT_MS", 1000)), 2000))
        if not _LIVE_SEM.acquire(timeout=2):
            fallback = cache.get(LATEST_KEY) or {}
            return {**{str(i): dict(fallback[str(i)]) for i, _ in pairs if str(i) in fallback}, **cached_out}
        try:
            results = ping_many([ip for _, ip in pairs], recheck=False, timeout_ms=live_timeout_ms, attempts=1)
        finally:
            _LIVE_SEM.release()
        fresh_out = {str(i): r for (i, _), r in zip(pairs, results)}
        _merge_live_ping_cache(fresh_out, {str(i): ip for i, ip in pairs})
        if LIVE_PING_TTL > 0 and fresh_out:
            recorded_at = time.monotonic()
            with _LIVE_LOCK:
                for pair in pairs:
                    if str(pair[0]) in fresh_out:
                        _LIVE_RECENT[pair] = (recorded_at, dict(fresh_out[str(pair[0])]))
    return {**cached_out, **fresh_out}


def ping_monitor_tick():
    """Continuously monitor the full inventory at the configured interval (default 60s)."""
    # Prevent submitting ThreadPoolExecutor work while Python is shutting down.
    if sys.is_finalizing():
        return
    from django.conf import settings
    interval = int(getattr(settings, "PING_SECONDS", 60))
    if interval <= 0:
        return
    locked_conn = None
    try:
        from django.db import connection
        if connection.vendor == "postgresql":
            with connection.cursor() as cur:
                cur.execute("SELECT pg_try_advisory_lock(%s)", [0x5641554C54504E])
                if not cur.fetchone()[0]:
                    return
            locked_conn = connection
    except Exception:
        locked_conn = None
    try:
        _ping_monitor_sweep(interval)
    finally:
        if locked_conn is not None and locked_conn.connection is not None:
            try:
                with locked_conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_unlock(%s)", [0x5641554C54504E])
            except Exception:
                pass


def _ping_monitor_sweep(interval):
    inventory = devices.id_ip_pairs()
    if not inventory:
        global _STAGED_SAMPLE
        with _CACHE_LOCK, cache.lock():
            _STAGED_SAMPLE = None
            _PENDING.clear()
            cache.delete(LATEST_KEY)
            cache.delete(FAILS_KEY)
            cache.delete(DOWN_SINCE_KEY)
        return
    sweep_start = time.monotonic()
    raw = ping_many([ip for _, ip in inventory])
    # Same rule as the Device Inventory page: a device that was online is reported offline only after
    # it failed TWO sweeps in a row, so one lost burst of ICMP replies (busy uplink, rate-limited ICMP)
    # does not make the two pages disagree.
    with _CACHE_LOCK, cache.lock():
        # A sweep can outlive a device edit. Do not attribute old probes to a new address.
        current_pairs = set(devices.id_ip_pairs())
        samples = [(pair, result) for pair, result in zip(inventory, raw) if pair in current_pairs]
        if not samples:
            return
        inventory, raw = zip(*samples)
        _commit_staged_locked(cache)
        previous = cache.get(LATEST_KEY) or {}
        fails = cache.get(FAILS_KEY) or {}
        results = [_apply_ping_sample(str(device_id), r, previous, fails)
                   for (device_id, _), r in zip(inventory, raw)]
        keep = max(180, interval * 3, int(time.monotonic() - sweep_start) + interval * 2)
        cache.set(FAILS_KEY, {str(i): fails.get(str(i), 0) for i, _ in inventory}, keep * 10)
        # The browser reads this full result instead of pinging every device on each page load.
        current = {str(i): r for (i, _), r in zip(inventory, results)}
        _record_transitions_locked(cache, previous, current, keep)
    try:
        from django.db import close_old_connections, connections
        close_old_connections()
    except ImportError:
        close_old_connections = connections = None
    try:
        times = [r["ms"] for r in results if r["up"] and r["ms"] is not None]
        PingHistory.objects.create(total=len(inventory), up=sum(1 for r in results if r["up"]),
                                   avg_ms=round(sum(times) / len(times), 1) if times else None)
        PingHistory.objects.filter(ts__lt=timezone.now() - timedelta(days=7)).delete()
    finally:
        if connections is not None:
            try:
                connections.close_all()
            except Exception:
                pass
