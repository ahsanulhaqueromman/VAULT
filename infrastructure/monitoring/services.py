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

from infrastructure.monitoring.cache_keys import DOWN_SINCE_KEY, EVENT_SEQ_KEY, EVENTS_KEY, FAILS_KEY, LATEST_KEY
from infrastructure.monitoring.models import DeviceOutage, DeviceUptimeDay, PingHistory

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


def _setting_on(key, default="1"):
    try:
        from infrastructure.scheduling.selectors import get_setting
        val = get_setting(key)
        return (val if val != "" else default) != "0"
    except Exception:
        return default != "0"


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


def _maintenance_ids():
    try:
        ids = devices.maintenance_device_ids()
        return set(ids) if isinstance(ids, (set, list, tuple)) else set()
    except Exception:
        return set()


def _record_uptime_day(inventory, results):
    """Aggregate one full-inventory ping sweep into DeviceUptimeDay (kept 90 days)."""
    try:
        today = timezone.localdate()
        existing = {row.device_id: row for row in DeviceUptimeDay.objects.filter(day=today)}
        to_create, to_update = [], []
        for (device_id, _), r in zip(inventory, results):
            up = 1 if r.get("up") else 0
            ms = r.get("ms") if r.get("up") and isinstance(r.get("ms"), (int, float)) else None
            row = existing.get(device_id)
            if row is None:
                to_create.append(DeviceUptimeDay(
                    device_id=device_id, day=today, checks=1, up_checks=up,
                    rtt_sum=float(ms) if ms is not None else 0.0,
                    rtt_count=1 if ms is not None else 0,
                    max_ms=float(ms) if ms is not None else None,
                ))
            else:
                row.checks += 1
                row.up_checks += up
                if ms is not None:
                    row.rtt_sum += float(ms)
                    row.rtt_count += 1
                    row.max_ms = float(ms) if row.max_ms is None else max(row.max_ms, float(ms))
                to_update.append(row)
        if to_create:
            DeviceUptimeDay.objects.bulk_create(to_create, ignore_conflicts=True)
        if to_update:
            DeviceUptimeDay.objects.bulk_update(to_update, ["checks", "up_checks", "rtt_sum", "rtt_count", "max_ms"])
        DeviceUptimeDay.objects.filter(day__lt=today - timedelta(days=90)).delete()
    except Exception:
        pass


def _record_outages(events, source, maint_ids):
    """Persist confirmed down/recovery transitions as DeviceOutage intervals (kept 90 days)."""
    if not events:
        return
    try:
        now_dt = timezone.now()
        for ev in events:
            key = str(ev.get("id") or "")
            if not key.isdigit():
                continue
            dev_id = int(key)
            if ev.get("kind") == "down":
                if not DeviceOutage.objects.filter(device_id=dev_id, ended_at__isnull=True).exists():
                    DeviceOutage.objects.create(
                        device_id=dev_id, started_at=now_dt, source=source,
                        maintenance=(dev_id in maint_ids),
                    )
            elif ev.get("kind") == "up":
                for row in DeviceOutage.objects.filter(device_id=dev_id, ended_at__isnull=True):
                    row.ended_at = now_dt
                    row.duration_s = max(0, int((now_dt - row.started_at).total_seconds()))
                    row.save(update_fields=["ended_at", "duration_s"])
        DeviceOutage.objects.filter(started_at__lt=now_dt - timedelta(days=90), ended_at__isnull=False).delete()
    except Exception:
        pass


def _record_transitions_locked(cache, previous, current, keep, source="monitor"):
    import time
    from domain.monitoring.rules import ping_transitions
    if not current:
        return
    down_since = cache.get(DOWN_SINCE_KEY) or {}
    flipped = [k for k, cur in current.items()
               if cur and (previous or {}).get(k) is not None and bool(cur.get("up")) != bool(previous[k].get("up"))]
    info_by_id = _device_info_map(flipped) if flipped else {}
    events, next_down_since = ping_transitions(previous, current, info_by_id, time.time(), down_since)
    cache.set(DOWN_SINCE_KEY, next_down_since, keep * 10)
    if not events:
        return
    maint_ids = _maintenance_ids()
    _record_outages(events, source, maint_ids)
    alert_events = [ev for ev in events if not (str(ev.get("id") or "").isdigit() and int(ev["id"]) in maint_ids)]
    if not alert_events or not _setting_on("device_down_alert", "1"):
        return
    seq = int(cache.get(EVENT_SEQ_KEY) or 0)
    stored = list(cache.get(EVENTS_KEY) or [])
    for ev in alert_events:
        seq += 1
        ev["seq"] = seq
        stored.append(ev)
    cache.set(EVENT_SEQ_KEY, seq, max(86400, keep * 20))
    cache.set(EVENTS_KEY, stored[-50:], max(600, keep * 2))


def offline_notification_state():
    """Current offline-device Bell notice + recent down/recovery transitions for /api/notifications."""
    from django.core.cache import cache
    from domain.monitoring.rules import offline_notice
    seq = int(cache.get(EVENT_SEQ_KEY) or 0)
    if not _setting_on("device_down_alert", "1"):
        return {"notice": None, "events": [], "sound": False, "seq": seq}
    latest = cache.get(LATEST_KEY) or {}
    maint_ids = _maintenance_ids()
    down_ids = [k for k, r in latest.items()
                if r and not r.get("up") and not (str(k).isdigit() and int(k) in maint_ids)]
    info = _device_info_map(down_ids) if down_ids else {}
    down_devices = [{"id": k, "name": (info.get(k) or {}).get("name", ""),
                     "ip": (info.get(k) or {}).get("ip", "")} for k in down_ids]
    return {
        "notice": offline_notice(down_devices),
        "events": list(cache.get(EVENTS_KEY) or []),
        "sound": _setting_on("device_down_sound", "1"),
        "seq": seq,
    }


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
                _record_transitions_locked(cache, previous, cached, keep, source="live")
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
        current = {str(i): r for (i, _), r in zip(inventory, results)}
        cache.set(LATEST_KEY, current, keep)
        _record_transitions_locked(cache, previous, current, keep, source="monitor")
    _record_uptime_day(inventory, results)
    times = [r["ms"] for r in results if r["up"] and r["ms"] is not None]
    PingHistory.objects.create(total=len(inventory), up=sum(1 for r in results if r["up"]),
                               avg_ms=round(sum(times) / len(times), 1) if times else None)
    PingHistory.objects.filter(ts__lt=timezone.now() - timedelta(days=7)).delete()
