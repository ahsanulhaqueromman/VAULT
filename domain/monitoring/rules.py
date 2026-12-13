"""Monitoring - rules for the Dashboard: when the backup disk is short of space, how the uptime chart is
thinned out, and how devices are counted per vendor and per last result. Pure Python."""
from datetime import timedelta
GB = 1024 ** 3
SHOW = 6                # rows per Dashboard list; the card says how many more there are
CHART_POINTS = 288      # uptime chart: a 640-pixel line needs no more; a 60 s sweep writes 1,440 a day
RESULTS = ("SUCCESS", "UNCHANGED", "FAILED")


def disk_status(total, free):
    """critical: under 2 GB or 5 % free; warning: under 15 % free; else ok."""
    if free < 2 * GB or (total and free / total < .05):
        return "critical"
    return "warning" if total and free / total < .15 else "ok"


def disk_summary(usage):
    """(total, used, free) bytes -> the Dashboard's disk card; None (could not be read) -> status unknown."""
    if usage is None:
        return {"total_bytes": 0, "free_bytes": 0, "used_percent": None, "status": "unknown"}
    total, used, free = usage
    return {"total_bytes": total, "free_bytes": free,
            "used_percent": round((used / total) * 100, 1) if total else 0, "status": disk_status(total, free)}


def thin_out(rows, points=CHART_POINTS):
    """Ping sweeps (ts, total, up, avg_ms), oldest first, averaged in equal groups so at most `points` rows are
    sent. The newest sweep is always kept as it is: the "Online (last check)" tile reads it."""
    if not rows:
        return []
    last, rest = rows[-1], rows[:-1]
    size = -(-len(rest) // max(1, points - 1)) if rest else 1
    out = []
    for i in range(0, len(rest), size):
        group = rest[i:i + size]
        ms = [r[3] for r in group if r[3] is not None]
        out.append((group[-1][0], round(sum(r[1] for r in group) / len(group)),
                    round(sum(r[2] for r in group) / len(group)), round(sum(ms) / len(ms), 1) if ms else None))
    out.append(last)
    return out


def inventory_counts(type_and_status, vendor_group):
    """[(device_type, last_status)] -> (vendors [(group, n)] biggest first, {result: n} with NONE for never
    backed up, total). vendor_group(device_type) -> "Cisco", "Huawei", ... or "Other"."""
    vendors, status = {}, {**{r: 0 for r in RESULTS}, "NONE": 0}
    for device_type, last_status in type_and_status:
        group = vendor_group(device_type)
        vendors[group] = vendors.get(group, 0) + 1
        status[last_status if last_status in RESULTS else "NONE"] += 1
    return sorted(vendors.items(), key=lambda x: -x[1]), status, len(type_and_status)


# ---------- what a network engineer looks at first ----------
# /api/ping?ids=: at most this many devices per request. The Ping column asks for the rows on screen (100 at most);
# without a cap any signed-in Viewer could make the server ping the whole inventory on every request.
PING_IDS_MAX = 200
SLOW_MS = 200                       # a reply slower than this is listed under Response time
AGE_BUCKETS = (("day", 1), ("week", 7), ("month", 30))   # last good backup at most N days old; older -> "older"


def backup_age(devices, newest_good, now):
    """How old each device's last good backup is (saved or unchanged).
    devices: [(id, name, ip)]; newest_good: {ip: datetime}. Returns {"buckets": {day, week, month, older, never},
    "oldest": the SHOW devices with the oldest backup (never backed up first), each {id, name, ip, ts, days}}."""
    buckets = {**{k: 0 for k, _ in AGE_BUCKETS}, "older": 0, "never": 0}
    rows = []
    for device_id, name, ip in devices:
        ts = newest_good.get(ip)
        if ts is None:
            buckets["never"] += 1
            rows.append((0, device_id, name, ip, None, None))
            continue
        days = max(0.0, (now - ts).total_seconds() / 86400)
        buckets[next((k for k, limit in AGE_BUCKETS if days <= limit), "older")] += 1
        rows.append((1, device_id, name, ip, ts, days))
    rows.sort(key=lambda r: (r[0], r[4] or now))
    oldest = [{"id": i, "name": n, "ip": ip, "ts": ts, "days": None if d is None else int(d)}
              for _, i, n, ip, ts, d in rows[:SHOW] if d is None or d > 1]
    return {"buckets": buckets, "oldest": oldest}


def response_times(latest):
    """The last ping sweep {device id: {up, ms}} -> {answered, median_ms, p95_ms, slow (count at or over SLOW_MS),
    slowest: [(device id, ms)] the SHOW slowest, slowest first}. None when the monitor has no sweep yet."""
    if not latest:
        return None
    times = sorted((r["ms"], int(k)) for k, r in latest.items()
                   if r and r.get("up") and isinstance(r.get("ms"), (int, float)))
    if not times:
        return {"answered": 0, "median_ms": None, "p95_ms": None, "slow": 0, "slowest": []}
    ms = [t for t, _ in times]
    pick = lambda q: round(ms[min(len(ms) - 1, int(q * len(ms)))], 1)
    return {"answered": len(ms), "median_ms": pick(.5), "p95_ms": pick(.95),
            "slow": sum(1 for t in ms if t >= SLOW_MS),
            "slowest": [(i, round(t, 1)) for t, i in reversed(times[-SHOW:])]}


def changed_after_backup(changes, newest_good):
    """Devices changed (Session Log) after their last good backup: the running configuration is not saved yet.
    changes: {ip: (datetime of the newest change, username)}; newest_good: {ip: datetime}.
    Returns [{ip, ts, user}] newest change first."""
    out = [{"ip": ip, "ts": ts, "user": user} for ip, (ts, user) in changes.items()
           if newest_good.get(ip) is None or ts > newest_good[ip]]
    return sorted(out, key=lambda r: r["ts"], reverse=True)


def down_for(fail_sweeps, interval_s):
    """Consecutive failed ping sweeps -> about how long a device has been down, in seconds (None when unknown)."""
    return fail_sweeps * interval_s if fail_sweeps and interval_s else None


def _names_line(names, keep=5):
    shown = ", ".join(names[:keep])
    extra = len(names) - keep
    return f"{shown} and {extra} more" if extra > 0 else shown


def offline_notice(down_devices):
    """Top-bar bell item for devices currently offline in the ping cache, or None when all are up."""
    if not down_devices:
        return None
    names = [d.get("name") or d.get("ip") or str(d.get("id", "")) for d in down_devices]
    return {
        "key": "devices-offline",
        "severity": "critical",
        "icon": "offline",
        "count": len(down_devices),
        "title": f"{len(down_devices)} device{'s' if len(down_devices) != 1 else ''} offline",
        "detail": _names_line(names),
        "page": "devices",
    }


def device_uptime_summary(day_rows, outage_rows, window_days, today, now):
    """Build per-device SLA %, daily availability strip, latency stats, and outage timeline.

    day_rows: [{"day": date, "checks": int, "up_checks": int, "rtt_sum": float, "rtt_count": int, "max_ms": float|None}]
    outage_rows: [{"started_at": dt, "ended_at": dt|None, "duration_s": int|None, "source": str, "maintenance": bool}]
    """
    days_n = window_days if window_days in (7, 30, 90) else 30
    by_day = {r["day"]: r for r in (day_rows or []) if r.get("day") is not None}
    series = []
    tot_checks = tot_up = rtt_cnt = 0
    rtt_sum = 0.0
    max_ms = None
    start_day = today - timedelta(days=days_n - 1)
    for offset in range(days_n):
        d = start_day + timedelta(days=offset)
        row = by_day.get(d)
        if not row or not row.get("checks"):
            series.append({"day": d.isoformat(), "uptime_pct": None, "checks": 0, "avg_ms": None, "max_ms": None})
            continue
        c = int(row["checks"])
        u = min(c, int(row.get("up_checks") or 0))
        rc = int(row.get("rtt_count") or 0)
        rs = float(row.get("rtt_sum") or 0.0)
        mx = row.get("max_ms")
        tot_checks += c
        tot_up += u
        rtt_cnt += rc
        rtt_sum += rs
        if mx is not None:
            max_ms = mx if max_ms is None else max(max_ms, float(mx))
        series.append({
            "day": d.isoformat(),
            "uptime_pct": round(u * 100.0 / c, 2),
            "checks": c,
            "avg_ms": round(rs / rc, 1) if rc else None,
            "max_ms": round(float(mx), 1) if mx is not None else None,
        })

    outages = []
    total_down_s = 0
    maint_outages = 0
    for o in (outage_rows or []):
        started = o["started_at"]
        ended = o.get("ended_at")
        ongoing = ended is None
        dur = o.get("duration_s")
        if dur is None and started is not None:
            end_ref = now if ongoing else ended
            dur = max(0, int((end_ref - started).total_seconds()))
        is_maint = bool(o.get("maintenance"))
        if is_maint:
            maint_outages += 1
        elif dur is not None:
            total_down_s += int(dur)
        outages.append({
            "started_at": started,
            "ended_at": ended,
            "duration_s": dur,
            "ongoing": ongoing,
            "source": o.get("source") or "monitor",
            "maintenance": is_maint,
        })

    non_maint_count = max(0, len(outages) - maint_outages)
    return {
        "days": days_n,
        "uptime_pct": round(tot_up * 100.0 / tot_checks, 2) if tot_checks else None,
        "total_checks": tot_checks,
        "avg_ms": round(rtt_sum / rtt_cnt, 1) if rtt_cnt else None,
        "max_ms": round(float(max_ms), 1) if max_ms is not None else None,
        "outage_count": non_maint_count,
        "maintenance_outages": maint_outages,
        "total_down_s": total_down_s,
        "mttr_s": round(total_down_s / non_maint_count) if non_maint_count else 0,
        "series": series,
        "outages": outages,
    }


def ping_transitions(previous, current, info_by_id, now_ts, down_since):
    """Detect up->down and down->up transitions between `previous` and `current` ping maps.

    Returns (events, next_down_since). Devices first seen down without an existing True entry
    in `previous` do not emit a transition event (avoids spurious alerts on initial sweep).
    """
    events = []
    next_down_since = {}
    down_since = down_since or {}
    now_f = float(now_ts)
    for key, cur in (current or {}).items():
        if not cur:
            continue
        is_up = bool(cur.get("up"))
        prev = (previous or {}).get(key)
        info = (info_by_id or {}).get(key) or {}
        name = info.get("name") or ""
        ip = info.get("ip") or ""
        if is_up:
            if prev is not None and not prev.get("up"):
                started = down_since.get(key)
                down_s = max(0, int(now_f - started)) if started is not None else None
                events.append({"kind": "up", "id": key, "name": name, "ip": ip, "at": now_f, "down_s": down_s})
        else:
            if prev is not None and prev.get("up"):
                events.append({"kind": "down", "id": key, "name": name, "ip": ip, "at": now_f, "down_s": None})
                next_down_since[key] = now_f
            else:
                next_down_since[key] = float(down_since.get(key, now_f))
    return events, next_down_since
