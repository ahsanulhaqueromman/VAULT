"""Monitoring - rules for the Dashboard: when the backup disk is short of space, how the uptime chart is
thinned out, and how devices are counted per vendor and per last result. Pure Python."""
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
