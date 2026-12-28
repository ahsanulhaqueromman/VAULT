"""A finished backup job in a few numbers: the summary the Backup Jobs page shows. Pure rule, no I/O."""


def unattempted(total, done, finished):
    """Only a closed job can have missing final results. Also works with older stored summaries."""
    return max(0, total - done) if finished else 0


def summarize(results, *, total=None):
    """Compact summary of a finished job for the Backup Jobs page (stored in BackupJob.summary).

    counts per status, average seconds per device that finished, the first 20 problem devices with
    their reason, and the ids of every FAILED device (for "Retry these devices")."""
    counts = {"SUCCESS": 0, "UNCHANGED": 0, "FAILED": 0, "CANCELLED": 0}
    secs, problems, failed_ids = [], [], []
    for row in results if isinstance(results, list) else []:
        if not isinstance(row, dict):
            continue
        status = row.get("status")
        status = status if status in counts else "FAILED"
        counts[status] += 1
        if status in ("SUCCESS", "UNCHANGED") and isinstance(row.get("secs"), (int, float)):
            secs.append(float(row["secs"]))
        if status in ("FAILED", "CANCELLED"):
            if status == "FAILED" and str(row.get("device_id", "")).isdigit():
                failed_ids.append(int(row["device_id"]))
            if len(problems) < 20:
                problems.append({"device_id": row.get("device_id"), "ip": row.get("ip", ""), "status": status,
                                 "name": row.get("name") or row.get("hostname") or row.get("ip", ""),
                                 "message": str(row.get("message", ""))[:300]})
    summary = {"counts": counts, "avg_device_s": round(sum(secs) / len(secs), 1) if secs else None,
               "problems": problems, "failed_ids": failed_ids}
    if total is not None:
        summary["unattempted"] = unattempted(total, sum(counts.values()), True)
    return summary
