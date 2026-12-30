"""Configuration change report: what changed on every device in the last 1, 3, 6 or 12 months.

Only CHANGED configurations are saved as files (unchanged runs write no file), so every saved version
inside the period is one configuration change. Each change is compared with the version before it -
for the first change in the period that is the last version saved BEFORE the period ("baseline").
Volatile lines (timestamps, "Building configuration ..." and similar) are ignored, exactly as when
a backup decides whether a configuration changed (services.normalize).
"""
import difflib
import re
import threading
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path

from django.utils import timezone

from infrastructure.devices import queries as devices

from infrastructure.backups import repositories as storage
from infrastructure.backups.selectors import folder_owners
from infrastructure.backups.services import normalize
from domain.backups import rules, secret_masking

PERIODS = rules.REPORT_MONTHS                   # months -> days
PREVIEW_LINES = 8                               # changed lines shown per change in the report


_STAMP = re.compile(r"_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})(?:_\d+)?$")


def _when(path):
    """Snapshot time from its file name (device_YYYYMMDD_HHMMSS.txt), else the file time."""
    return _when_of(str(path))


@lru_cache(maxsize=65536)           # saved snapshots never change; reuse parsed timestamps across reports
def _when_of(path):
    path = Path(path)
    m = _STAMP.search(path.stem)
    tz = timezone.get_current_timezone()
    if m:
        try:
            return datetime(*map(int, m.groups())).replace(tzinfo=tz)
        except ValueError:
            pass
    return datetime.fromtimestamp(path.stat().st_mtime, tz=tz)


def _compare(old_text, new_text):
    """(lines added, lines removed, raw preview lines, context-masked preview lines)."""
    old_lines, new_lines = normalize(old_text).splitlines(), normalize(new_text).splitlines()
    added = removed = 0
    raw_hits = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines).get_opcodes():
        if tag == "equal":
            continue
        if tag in ("delete", "replace"):
            removed += i2 - i1
            for i in range(i1, i2):
                if len(raw_hits) < PREVIEW_LINES and old_lines[i].strip():
                    raw_hits.append(("-", i))
        if tag in ("insert", "replace"):
            added += j2 - j1
            for j in range(j1, j2):
                if len(raw_hits) < PREVIEW_LINES and new_lines[j].strip():
                    raw_hits.append(("+", j))
    if not raw_hits:
        return added, removed, [], []
    old_masked = secret_masking.mask_lines(old_lines)
    new_masked = secret_masking.mask_lines(new_lines)
    preview, masked_preview = [], []
    for sign, idx in raw_hits:
        src = old_lines if sign == "-" else new_lines
        msrc = old_masked if sign == "-" else new_masked
        preview.append(sign + " " + src[idx].strip()[:160])
        masked_preview.append(sign + " " + msrc[idx].strip()[:160])
    return added, removed, preview, masked_preview


# Saved backups never change once written, so a comparison is cached by (file, modification time).
# With 500-1000 devices the first report reads the files once; later reports reuse the results.
@lru_cache(maxsize=25000)
def _compare_files(old_path, old_mtime, new_path, new_mtime):
    added, removed, preview, masked = _compare(storage.read_text(Path(old_path)),
                                               storage.read_text(Path(new_path)))
    return added, removed, tuple(preview), tuple(masked)


@lru_cache(maxsize=25000)
def _line_count(path, mtime):
    return len(normalize(storage.read_text(Path(path))).splitlines())


def change_report(months=None, start=None, end=None, *, paging=None, query="", only_changes=False):
    """Changes in the last `months` (1, 3, 6, 12), or between `start` and `end` (a chosen month range)."""
    now = timezone.localtime()
    if start is None:
        start = now - timedelta(days=PERIODS[months])
    end = min(end or now, now)
    devices_by_key = folder_owners(devices.backup_inventory())

    rows, present = [], set()
    for folder, stamp in storage.device_folders():
        present.add(folder.name)
        part = _device_part(folder, stamp, start, end)
        if part is None:
            continue
        device = devices_by_key.get(folder.name.lower())
        # Fresh dicts every call: the cached part is shared, and the view blanks previews for Viewers.
        rows.append({**part, "device_id": device.id if device else None, "ip": device.ip if device else "",
                     "type": device.device_type if device else "", "timeline": part["timeline"]})
    with _PARTS_LOCK:                                   # devices whose folder is gone: forget their cached part
        for name in [n for n in _PARTS if n not in present]:
            del _PARTS[name]
    rows.sort(key=lambda r: (-r["changes"], r["last_change"] == "", r["device"].lower(), r["device"]))
    changed = [r for r in rows if r["changes"]]
    selected, extra = rows, {}
    if paging:
        from infrastructure.backups.selectors import folder_page
        selected, extra["pagination"] = folder_page(changed if only_changes else rows, paging, query, report=True)
    for row in selected:
        row["timeline"] = [dict(c) for c in row["timeline"]]
    return {
        **extra, "months": months, "from": start.strftime("%Y-%m-%d"), "to": end.strftime("%Y-%m-%d"),
        "summary": {"devices": len(rows), "changed": len(changed), "unchanged": len(rows) - len(changed),
                    "changes": sum(r["changes"] for r in rows), "added": sum(r["added"] for r in rows),
                    "removed": sum(r["removed"] for r in rows)},
        "devices": selected,
    }


# One device's part of the report, kept until that device gets a new backup (its folder time changes) or the
# period moves past one of its versions. With thousands of devices a report then only re-reads the devices
# that changed; the rest is a dictionary look-up. Device name / IP / type are added fresh on every call.
_PARTS = {}          # folder name -> (folder stamp, files, times, {period_key: part})
_PARTS_LOCK = threading.Lock()
_MAX_FOLDER_PERIODS = 4


def _device_part(folder, stamp, start, end):
    with _PARTS_LOCK:
        hit = _PARTS.get(folder.name)
    if hit and hit[0] == stamp:
        files, times, parts_by_key = hit[1], hit[2], hit[3]
    else:
        files, times, parts_by_key = [], [], {}
        for f in storage.versions(folder, stamp):       # from the version index, not a walk of the disk
            try:
                times.append(_when(f))
                files.append(f)
            except FileNotFoundError:
                continue
    # Which versions are before / inside the period decides the result, so that is the cache key.
    dated = [i for i, t in enumerate(times) if t <= end]          # versions saved after the range are ignored
    before = [i for i in dated if times[i] < start]
    inside = tuple(i for i in dated if times[i] >= start)
    key = (before[-1] if before else -1, inside, dated[-1] if dated else -1)
    with _PARTS_LOCK:
        cached_part = parts_by_key.get(key)
    if cached_part is not None:
        return cached_part
    part = _build_part(folder, files, times, dated, before, inside)
    with _PARTS_LOCK:
        cur = _PARTS.get(folder.name)
        if cur and cur[0] == stamp:
            bucket = cur[3]
        else:
            bucket = {}
            _PARTS[folder.name] = (stamp, files, times, bucket)
        if key not in bucket and len(bucket) >= _MAX_FOLDER_PERIODS:
            bucket.pop(next(iter(bucket)))
        bucket[key] = part
    return part


def _build_part(folder, files, times, dated, before, inside):
    if not dated:
        return None
    cut = len(str(folder)) + 1

    def rel(path):
        return str(path)[cut:].replace("\\", "/")
    prev = files[before[-1]] if before else None
    changes = []
    for i in inside:
        f, t = files[i], times[i]
        while True:
            entry = {"file": rel(f), "time": t.strftime("%Y-%m-%d %H:%M:%S"), "prev": rel(prev) if prev else ""}
            try:
                if prev is None:
                    entry.update(first=True, added=_line_count(str(f), f.stat().st_mtime_ns), removed=0,
                                 preview=[], masked_preview=[])
                else:
                    added, removed, preview, masked = _compare_files(str(prev), prev.stat().st_mtime_ns,
                                                                     str(f), f.stat().st_mtime_ns)
                break
            except FileNotFoundError:
                if prev is not None and not prev.exists():
                    prev = None
                    continue
                # f was deleted while the report ran (retention, or by hand): leave this version out, keep the report
                entry = None
                break
        if entry is None:
            continue
        if prev is not None:
            if not added and not removed:
                # Saved only because a clock / "last change" line differed (older builds, e.g. IOS XR):
                # not a real change, so it is left out and the next version compares with the same base.
                continue
            entry.update(first=False, added=added, removed=removed, preview=list(preview),
                         masked_preview=list(masked))
        changes.append(entry)
        prev = f
    real = [c for c in changes if not c["first"]]
    return {
        "device": folder.name,
        "changes": len(real),
        "first_backup_in_period": any(c["first"] for c in changes),
        "added": sum(c["added"] for c in real),
        "removed": sum(c["removed"] for c in real),
        "last_change": real[-1]["time"] if real else "",       # a first backup is not a change
        "baseline": rel(files[before[-1]]) if before else "",
        "latest": rel(files[dated[-1]]),        # newest version inside the range
        "timeline": list(reversed(changes)),  # CSV and PDF export every change in this range
    }
