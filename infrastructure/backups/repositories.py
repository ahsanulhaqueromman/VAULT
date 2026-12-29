"""Safe filesystem storage for dated, year/date configuration snapshots.

Layout: data/backups/<device>/<YYYY>/<Mon>/<DD>/<device>_<timestamp>.txt
Each run also updates run.json in its day folder. Unchanged runs write metadata only,
never a duplicate configuration file.
"""
from django.core.cache import cache
import json
import os
import re
import shutil
import tempfile
import threading
import time
import zipfile
import hashlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.utils import timezone

from core.exceptions import ApiError
from domain.backups.config_guard import content_problem
from core.utils import DT_FORMAT
from infrastructure.backups import envelope, ip_candidate_index


_ROOT_CACHE = ("", None)


def root():
    raw = str(settings.BACKUP_DIR)
    if _ROOT_CACHE[0] == raw and _ROOT_CACHE[1] is not None:
        return _ROOT_CACHE[1]
    resolved = Path(raw).resolve()
    globals()["_ROOT_CACHE"] = (raw, resolved)
    return resolved


def safe_name(name):
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(name)).strip(" .") or "device"


def read_snapshot_bytes(path):
    """Return original bytes for legacy and authenticated encrypted snapshots."""
    try:
        return envelope.open_snapshot(path.read_bytes())
    except envelope.BackupEnvelopeError as exc:
        raise ApiError(409, "Could not decrypt or verify the configuration snapshot. Check the recovery key.") from exc


def read_text(path):
    return read_snapshot_bytes(path).decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


_STAMP = re.compile(r"_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})(?:_(\d+))?$")


def _snapshot_datetime(path):
    """Snapshot timestamp from filename YYYYMMDD_HHMMSS, else file mtime in local timezone."""
    tz = timezone.get_current_timezone() if settings.configured else None
    match = _STAMP.search(path.stem)
    if match:
        try:
            dt = datetime(*map(int, match.groups()[:6]))
            return timezone.make_aware(dt, tz) if tz else dt
        except (ValueError, OverflowError, OSError):
            pass
    return datetime.fromtimestamp(path.stat().st_mtime, tz=tz)


def _order_key(path, stem=None):
    """Order snapshots by time, then numeric collision suffix (_10 follows _9)."""
    match = _STAMP.search(stem if stem is not None else path.stem)
    if match:
        try:
            dt = datetime(*map(int, match.groups()[:6]))
            if settings.configured:
                dt = timezone.make_aware(dt, timezone.get_current_timezone())
            return (dt.timestamp(), int(match[7] or 1), str(path))
        except (ValueError, OverflowError, OSError):
            pass
    return (path.stat().st_mtime, 1, str(path))


def _walk_versions(folder, *, strict=False):
    """Every *.txt snapshot under `folder`, oldest first (os.scandir: far faster than Path.rglob)."""
    found, stack = [], [str(folder)]
    while stack:
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    elif entry.name.endswith(".txt") and entry.is_file(follow_symlinks=False):
                        path = Path(entry.path)
                        found.append((_order_key(path, entry.name[:-4]), path))
        except (FileNotFoundError, NotADirectoryError):
            if strict:
                raise
            continue
    found.sort(key=lambda item: item[0])
    return [path for _, path in found]


# ---- Version index ------------------------------------------------------------------------------------
# With 20,000 devices a walk of every device folder takes minutes, so the list of snapshots of each device
# folder is kept in memory and read again only when that folder changed. Every function here that adds or
# removes a snapshot calls _changed(): it drops the entry AND moves the device folder's modification time
# forward, so another process sharing the disk (manage.py run_background) sees the change too.
# Unchanged runs only rewrite run.json and leave the index alone. INDEX_MAX_AGE reads an entry again now
# and then, in case files were copied in or deleted by hand.
INDEX_MAX_AGE = 6 * 3600
_INDEX = {}                       # device folder path -> (folder mtime_ns, read at, [snapshot Path, ...])
_INDEX_LOCK = threading.Lock()


def _device_folder_of(path):
    """The device folder (first level under the backup root) that holds `path`, or None."""
    try:
        rel = Path(path).resolve().relative_to(root().resolve())
    except (ValueError, OSError):
        return None
    return root() / rel.parts[0] if rel.parts else None


def _changed(path,replay=False):
    """A snapshot was added or removed under `path`: forget its device folder's version list."""
    folder = _device_folder_of(path)
    if folder is not None:
        with _INDEX_LOCK:
            _INDEX.pop(str(folder), None)
        try:                      # strictly newer mtime, even on a file system with a coarse clock
            old = folder.stat().st_mtime_ns
            new = max(time.time_ns(), old + 1_000_000)
            os.utime(folder, ns=(new, new))
        except OSError:
            pass
    transition=_invalidate()
    if folder is not None:
        from infrastructure.backups import duplicate_audit
        duplicate_audit.enqueue_folder(folder.name,replay=replay,transition=transition)


def versions(folder, stamp=None):
    """Configuration snapshots under a device or date folder, oldest first.

    Prefer the timestamp embedded in current filenames so copying/restoring a backup
    does not accidentally make an old snapshot appear newer just because its mtime changed.
    A file name without a timestamp falls back to the file's mtime. Device folders are served from the version index.
    """
    folder = Path(folder)
    if os.path.dirname(str(folder)) != str(root()):             # quick check first: called once per device
        if folder.parent.resolve() != root().resolve():
            return _walk_versions(folder) if folder.exists() else []
        folder = root() / folder.name             # one index key per device folder, resolved or not
    if stamp is None:
        try:
            stamp = folder.stat().st_mtime_ns
        except OSError:
            return []
    key = str(folder)
    with _INDEX_LOCK:
        hit = _INDEX.get(key)
    if hit and hit[0] == stamp and time.monotonic() - hit[1] < INDEX_MAX_AGE:
        return list(hit[2])
    files = _walk_versions(folder)
    with _INDEX_LOCK:
        _INDEX[key] = (stamp, time.monotonic(), files)
    return list(files)


def device_folders(*, strict=False):
    """[(folder Path, mtime_ns)] of every device folder under the backup root (one directory listing)."""
    out = []
    try:
        with os.scandir(root()) as entries:
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        out.append((root() / entry.name, entry.stat(follow_symlinks=False).st_mtime_ns))
                except OSError:
                    if strict:
                        raise
                    continue
    except FileNotFoundError:
        pass
    return out


def latest_file(folder):
    files = versions(folder)
    return files[-1] if files else None


def device_folder(name, create=False):
    folder = root() / safe_name(name)
    if create:
        folder.mkdir(parents=True, exist_ok=True)
    return folder


def day_folder(name, when=None):
    when = when or timezone.localtime()
    folder = device_folder(name, create=True) / f"{when:%Y}" / when.strftime("%b") / f"{when:%d}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def write_run_metadata(folder, *, status, backup_at, last_change_at="", last_change_file="", message=""):
    payload = {
        "status": status,
        "backup_date": backup_at.strftime(DT_FORMAT),
        "last_change_date": last_change_at,
        "last_change_file": last_change_file,
        "message": message,
    }
    _write_json_atomic(folder / "run.json", payload)
    return payload


def _write_atomic(path, text):
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_json_atomic(path, payload):
    """Write via a temp file + rename so a reader (or a crash) never sees a half-written run.json."""
    _write_atomic(path, json.dumps(payload, ensure_ascii=False, indent=2))


@dataclass
class StagedBackup:
    """A new snapshot written to a hidden temporary file, not yet visible as a backup.

    All-or-nothing saving (services.backup_device):
      1. stage_backup()    - the whole configuration is written and flushed to disk under a temporary name
                             (".part"; versions() only lists *.txt, so nobody can see or download it yet)
      2. publish_staged()  - one atomic rename, done INSIDE the database transaction that records the
                             backup, so the file and the database row appear together or not at all
      3. finalize_backup() - checksum and run.json; pruning follows verification
    discard_staged() removes every trace when anything before the commit fails.
    """
    name: str
    when: datetime
    tmp: Path
    final: Path
    rel: str
    published: bool = False


def _unique_snapshot_path(folder, name, when):
    base = safe_name(name)
    stem = f"{base}_{when:%Y%m%d_%H%M%S}"
    candidate = folder / f"{stem}.txt"
    n = 2
    while candidate.exists():
        candidate = folder / f"{stem}_{n}.txt"
        n += 1
    return candidate


def stage_backup(name, text, when=None):
    # Encrypt before creating a staging file; plaintext never reaches .part or .txt.
    payload = envelope.seal(text.encode("utf-8"))
    when = when or timezone.localtime()
    folder = day_folder(name, when)
    final = _unique_snapshot_path(folder, name, when)
    fd, tmp = tempfile.mkstemp(prefix="." + final.name + ".", suffix=".part", dir=str(folder))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        _remove_empty_parents(folder, name)
        raise
    return StagedBackup(name, when, Path(tmp), final, final.relative_to(device_folder(name)).as_posix())


def publish_staged(staged):
    """Make the staged snapshot visible under its final name without overwriting an existing snapshot."""
    dev_root = device_folder(staged.name)
    stem = staged.final.stem
    candidate = staged.final
    n = 2
    while True:
        try:
            os.link(staged.tmp, candidate)
            os.unlink(staged.tmp)
            staged.final = candidate
            staged.rel = candidate.relative_to(dev_root).as_posix()
            break
        except FileExistsError:
            candidate = staged.final.parent / f"{stem}_{n}.txt"
            n += 1
        except OSError:
            while candidate.exists():
                candidate = staged.final.parent / f"{stem}_{n}.txt"
                n += 1
            os.replace(staged.tmp, candidate)
            staged.final = candidate
            staged.rel = candidate.relative_to(dev_root).as_posix()
            break
    staged.published = True
    _changed(staged.final,replay=True)


def discard_staged(staged):
    """Undo a staged (or just published) snapshot: the backup did not complete, so nothing may remain."""
    for path in (staged.tmp, staged.final if staged.published else None):
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            if path==staged.final:
                _remove_candidate_index(path)
    _remove_empty_parents(staged.final.parent, staged.name)
    _changed(device_folder(staged.name))


def _remove_empty_parents(folder, name):
    """Delete date folders left empty by a discarded snapshot (never the device folder itself)."""
    stop = device_folder(name)
    for parent in [folder, *folder.parents]:
        if parent == stop or parent == root():
            break
        try:
            if parent.is_dir() and not any(parent.iterdir()):
                parent.rmdir()
            else:
                break
        except OSError:
            break


def finalize_backup(staged):
    """Write integrity and day metadata. Version pruning follows verification."""
    path = staged.final
    # SHA-256 sidecar for later integrity checks (hidden from the UI: versions() only lists *.txt).
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            checksum.update(block)
    digest = checksum.hexdigest()
    _write_text_atomic(path.with_suffix(path.suffix + ".sha256"), f"{digest}  {path.name}\n")
    write_run_metadata(path.parent, status="SUCCESS", backup_at=staged.when,
                       last_change_at=staged.when.strftime(DT_FORMAT), last_change_file=staged.rel,
                       message="Configuration changed; a new snapshot was saved.")
    # A bounded derivative only: the source backup remains authoritative.
    ip_candidate_index.build(path,read_text)
    from infrastructure.backups import ip_suggestions
    ip_suggestions.enqueue(root(),path)


def _remove_candidate_index(path):
    ip_candidate_index.remove(path)
    from infrastructure.backups import ip_suggestions
    ip_suggestions.enqueue(root(),path)


def _write_text_atomic(path, text):
    _write_atomic(path, text)


def protect_previous(path):
    """A planned reduction must leave a rollback copy even under a one-version or age limit."""
    _write_text_atomic(path.with_suffix(".txt.keep"), "Previous configuration before an approved reduction\n")


def protected(path):
    try:
        path.with_suffix(".txt.keep").lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True  # uncertain protection state: never prune
    return True


def prune_versions(name):
    keep = settings.KEEP_VERSIONS
    if keep > 0:
        dev_folder = device_folder(name)
        old_files = [p for p in versions(dev_folder)[:-keep] if not protected(p)]
        for old in old_files:
            old.unlink(missing_ok=True)
            old.with_suffix(old.suffix + ".sha256").unlink(missing_ok=True)
            _remove_candidate_index(old)
            for parent in old.parents:
                if parent == dev_folder or parent == root():
                    break
                try:
                    if any(parent.rglob("*.txt")) or any(parent.rglob("*.part")):
                        break
                    shutil.rmtree(parent)
                except OSError:
                    break
        if old_files:
            _changed(dev_folder)
            return True
    return False


def record_unchanged(name, when=None, last_file=None, last_change_at=""):
    """Record that a scheduled/manual check ran but config was unchanged; do not duplicate config."""
    when = when or timezone.localtime()
    folder = day_folder(name, when)
    # If a NEW snapshot was already saved earlier today, keep that SUCCESS record. Overwriting it with
    # "UNCHANGED" made the day look empty ("no data") in the Backups tree although the file exists.
    meta_file = folder / "run.json"
    if meta_file.is_file() and any(folder.glob("*.txt")):
        try:
            existing = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            existing = {}
        if isinstance(existing, dict) and existing.get("status") == "SUCCESS":
            existing["last_check_date"] = when.strftime(DT_FORMAT)
            _write_json_atomic(meta_file, existing)
            return existing
    rel = last_file.relative_to(device_folder(name)).as_posix() if last_file else ""
    if not last_change_at and last_file:
        last_change_at = _snapshot_datetime(last_file).strftime(DT_FORMAT)
    return write_run_metadata(folder, status="UNCHANGED", backup_at=when,
                              last_change_at=last_change_at, last_change_file=rel,
                              message="No configuration change. Previous saved configuration is retained.")


def _rel_to(path, folder):
    sp, sf = str(path), str(folder)
    if sp.startswith(sf + os.sep):
        return sp[len(sf) + 1:].replace("\\", "/")
    try:
        return path.relative_to(folder).as_posix()
    except ValueError:
        return path.resolve().relative_to(folder.resolve()).as_posix()


def file_info(path, device_root=None):
    st = path.stat()
    snap_dt = _snapshot_datetime(path)
    filename = _rel_to(path, device_root) if device_root else path.name
    return {"file": filename, "name": path.name, "size": st.st_size, "time": snap_dt.strftime(DT_FORMAT)}


SUMMARY_KEY = "backup-summaries"
SUMMARY_TTL = 30  # seconds; every write below clears it, so the page is never stale for long


def summaries():
    """Backup folder summaries, cached briefly so a page load does not walk the whole backup tree."""
    data = cache.get(SUMMARY_KEY)
    if data is None:
        data = _scan_summaries()
        cache.set(SUMMARY_KEY, data, SUMMARY_TTL)
    return data


def _invalidate():
    cache.delete(SUMMARY_KEY)
    from infrastructure.backups import ip_suggestions
    return ip_suggestions.mark_changed(root())


_ROWS = {}            # device folder name -> (folder mtime_ns, summary row): rebuilt only for changed folders
_ROWS_LOCK = threading.Lock()


def _scan_summaries():
    """One summary per device: saved configuration count, latest snapshot and last check."""
    out, seen = [], set()
    for folder, stamp in device_folders():
        seen.add(folder.name)
        with _ROWS_LOCK:
            hit = _ROWS.get(folder.name)
        if hit and hit[0] == stamp:
            row = hit[1]
        else:
            files = versions(folder, stamp)
            row = None
            if files:
                try:
                    latest_info = file_info(files[-1], folder)
                except OSError:
                    with _INDEX_LOCK:
                        _INDEX.pop(str(folder), None)
                else:
                    cut = len(str(folder)) + 1
                    row = {"name": folder.name, "count": len(files), "latest": latest_info,
                           "previous": str(files[-2])[cut:].replace("\\", "/") if len(files) > 1 else ""}
            with _ROWS_LOCK:
                _ROWS[folder.name] = (stamp, row)
        if row:
            out.append(dict(row, latest=dict(row["latest"])))
    with _ROWS_LOCK:
        for gone in set(_ROWS) - seen:
            _ROWS.pop(gone, None)
    return sorted(out, key=lambda d: d["latest"]["time"], reverse=True)


def folder_of(name):
    base = root().resolve()
    try:
        folder = (base / name).resolve()
    except (ValueError, OSError):
        raise ApiError(404, "Not found") from None
    if folder.parent != base or not folder.is_dir():
        raise ApiError(404, "Not found")
    return folder


def folders_of(names):
    base, out, seen = root().resolve(), [], set()
    for name in names:
        if isinstance(name, str):
            try:
                folder = (base / name).resolve()
            except (ValueError, OSError):
                continue
            if folder.parent == base and folder.is_dir() and folder not in seen:
                seen.add(folder)
                out.append(folder)
    return out


def resolve(device, filename):
    folder = folder_of(device)
    try:
        path = (folder / filename).resolve()
    except (ValueError, OSError):
        raise ApiError(404, "Not found") from None
    if folder.resolve() not in path.parents or not path.is_file() or path.suffix.lower() != ".txt":
        raise ApiError(404, "Not found")
    return path


def tree_for_device(folder):
    """Return a chronological Year > abbreviated Month > Day tree.

    Folders are laid out <year>/<Mon>/<DD>.
    """
    years = []
    latest = None
    if not folder.exists():
        return {"device": folder.name, "years": []}

    month_names = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    month_order = {name: i for i, name in enumerate(month_names, 1)}
    for yp in sorted((p for p in folder.iterdir() if p.is_dir() and p.name.isdigit() and len(p.name) == 4), reverse=True):
        month_map = {}
        for child in yp.iterdir():
            if not child.is_dir():
                continue
            # <year>/<Mon>/<DD>
            if child.name in month_order:
                mnum = month_order[child.name]
                for dp in child.iterdir():
                    if dp.is_dir() and dp.name.isdigit() and 1 <= int(dp.name) <= 31:
                        month_map.setdefault(mnum, []).append((int(dp.name), dp))

        months = []
        for mnum in sorted(month_map, reverse=True):
            days = []
            for day_num, dp in sorted(month_map[mnum], key=lambda x: x[0], reverse=True):
                meta = {}
                mf = dp / "run.json"
                if mf.is_file():
                    try:
                        meta = json.loads(mf.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        meta = {}
                day_entries = []
                for f in dp.glob("*.txt"):
                    try:
                        day_entries.append((_order_key(f), file_info(f, folder)))
                    except OSError:
                        continue
                day_entries.sort(key=lambda item: item[0], reverse=True)
                if day_entries and (latest is None or day_entries[0][0] > latest[0]):
                    latest = day_entries[0]
                files = [info for _, info in day_entries]
                if meta or files:
                    days.append({"day": f"{day_num:02d}", "date": f"{yp.name}-{mnum:02d}-{day_num:02d}",
                                 "metadata": meta, "files": files})
            if days:
                months.append({"month": month_names[mnum-1], "month_number": mnum, "days": days})
        if months:
            years.append({"year": yp.name, "months": months})
    return {"device": folder.name, "years": years, "latest_file": latest[1]["file"] if latest else ""}


def delete_file(path):
    device_root = path
    while device_root.parent != root().resolve() and device_root.parent != device_root:
        device_root = device_root.parent
    path.unlink()
    path.with_suffix(".txt.keep").unlink(missing_ok=True)
    # Remove the matching checksum when a configuration snapshot is deleted.
    path.with_suffix(path.suffix + ".sha256").unlink(missing_ok=True)
    _remove_candidate_index(path)
    for parent in path.parents:
        if parent == device_root or parent == root():
            break
        try:
            if any(parent.rglob("*.txt")) or any(parent.rglob("*.part")):
                break
            shutil.rmtree(parent)
        except OSError:
            break
    _changed(device_root)


def retention_fallback(folder, files, cutoff):
    """Protect the last verifiable file if a newer snapshot has become unreadable or corrupt."""
    if len(files) < 2 or _order_key(files[0])[0] >= cutoff:
        return None
    for path in reversed(files):
        try:
            status, _ = verify_snapshot(folder.name, path.relative_to(folder).as_posix())
        except (ApiError, OSError):
            continue
        if status == "verified":
            return path
    return None


def prune_older_than(cutoff, removed_from=None):
    """Delete configuration snapshots taken before `cutoff` (a Unix timestamp) in every device folder.

    The newest snapshot of each device is always kept, however old it is: a device whose configuration
    has not changed for a long time keeps its only (current) backup. Date folders left without any
    snapshot are removed together with their run.json. Returns (files removed, bytes freed); the device folders
    that lost a file are appended to `removed_from` when it is a list."""
    count = freed = 0
    for folder, _ in device_folders():
        files = versions(folder)
        fallback = retention_fallback(folder, files, cutoff)
        removed = False
        for path in files[:-1]:                       # oldest first; the last one is never touched
            try:
                if _order_key(path)[0] >= cutoff:
                    break                             # sorted oldest first: everything after is newer
                if path == fallback or protected(path):
                    continue
                size = path.stat().st_size
                path.unlink()
                path.with_suffix(path.suffix + ".sha256").unlink(missing_ok=True)
                _remove_candidate_index(path)
            except OSError:
                continue
            count, freed, removed = count + 1, freed + size, True
            for parent in path.parents:              # day / month / year folders that now hold no snapshot
                if parent == folder or parent == root():
                    break
                try:
                    if any(parent.rglob("*.txt")) or any(parent.rglob("*.part")):
                        break
                    shutil.rmtree(parent)
                except OSError:
                    break
        if removed:
            _changed(folder)
            if removed_from is not None:
                removed_from.append(folder)
    return count, freed


def missing_files(folder, rows):
    """Ids of the rows (id, file, previous; paths relative to the device folder) whose file or previous version
    is no longer on disk."""
    return [pk for pk, file, previous in rows
            if not ((Path(folder) / file).is_file() and (Path(folder) / previous).is_file())]


def delete_folders(folders):
    count = 0
    try:
        for folder in folders:
            count += len(versions(folder))
            try:
                shutil.rmtree(folder)
            except FileNotFoundError:
                continue
            from infrastructure.backups import ip_suggestions
            ip_suggestions.enqueue(root(),folder,folder=True)
            _changed(folder)
    except BaseException:
        # An interrupted recursive deletion may have changed files before the
        # folder event was emitted. A marker-only change forces reconciliation.
        _invalidate()
        raise
    return count


def _archive_snapshot_name(folder, path):
    """Stable, portable archive name: HOSTNAME_YYYYMMDD.txt."""
    # Current snapshots include YYYYMMDD_HHMMSS in the basename. Older backups may not,
    # so fall back to the file's modification date in the configured local timezone.
    match = re.search(r"_(\d{8})(?:_\d{6})?$", path.stem)
    if match:
        date_part = match.group(1)
    else:
        from datetime import timezone as dt_timezone
        stamp = datetime.fromtimestamp(path.stat().st_mtime, tz=dt_timezone.utc).astimezone(timezone.get_current_timezone())
        date_part = stamp.strftime("%Y%m%d")
    return f"{safe_name(folder.name)}_{date_part}.txt"


ZIP_SPOOL_BYTES = 32 * 1024 * 1024     # a ZIP bigger than this is written to a temporary file, not kept in RAM


def zip_of(folders, every_version=False, transform=None):
    """Create a ZIP (file object at position 0). Latest mode contains one dated TXT per device.
    transform(text) -> text rewrites each file on the way in (secret masking for non-administrators).
    Small archives stay in memory; "every version of 20,000 devices" spills to a temporary file that is
    deleted when the download response closes it, so one download cannot use up the server's memory."""
    buf, count = tempfile.SpooledTemporaryFile(max_size=ZIP_SPOOL_BYTES, prefix="vault-zip-"), 0
    used_names = set()
    try:
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for folder in folders:
                files = _walk_versions(folder, strict=True)
                if not files:
                    raise ApiError(409, f"No snapshots available for {folder.name}. Refresh the list or select other devices.")
                for f in (files if every_version else files[-1:]):
                    if every_version:
                        arc = f"{safe_name(folder.name)}/{_rel_to(f, folder)}"
                    else:
                        arc = _archive_snapshot_name(folder, f)
                        # two devices whose folder names clean to the same text must not replace each other
                        if arc in used_names:
                            stem, suffix = arc[:-4], arc[-4:]
                            index = 2
                            while f"{stem}_{index}{suffix}" in used_names:
                                index += 1
                            arc = f"{stem}_{index}{suffix}"
                        used_names.add(arc)
                    if transform:
                        z.writestr(arc, transform(read_text(f)))
                    else:
                        # Do not archive on-disk ciphertext as if it were a router configuration.
                        info = zipfile.ZipInfo.from_file(f, arc)
                        z.writestr(info, read_snapshot_bytes(f), compress_type=zipfile.ZIP_DEFLATED)
                    count += 1
        if not count:
            raise ApiError(404, "No backup files found")
    except OSError as exc:
        buf.close()
        raise ApiError(409, "Could not read every backup. Refresh and retry the download.") from exc
    except BaseException:
        buf.close()
        raise
    buf.seek(0)
    return buf, count


def verify_snapshot(device, filename):
    """Check a saved snapshot without returning its contents or trusting a missing digest."""
    path = resolve(device, filename)
    sidecar = path.with_suffix(path.suffix + ".sha256")
    try:
        raw = path.read_bytes()
        digest = hashlib.sha256(raw)
        try:
            plain = envelope.open_snapshot(raw)
        except envelope.BackupEnvelopeError:
            return "invalid", "Encrypted configuration authentication failed"
        if problem := content_problem(plain):
            return problem
        if sidecar.is_symlink():
            return "invalid", "Invalid checksum file"
        if not sidecar.is_file():
            return "unverified", "No saved checksum for this version"
        with sidecar.open("rb") as stream:
            checksum = stream.read(1024)
        if not re.fullmatch(rb"[0-9a-fA-F]{64}  [^\r\n]+\r?\n?", checksum):
            return "invalid", "Malformed checksum file"
        if checksum[:64].lower() != digest.hexdigest().encode("ascii"):
            return "mismatch", "File differs from the saved checksum"
        return "verified", "SHA-256 matches the saved snapshot"
    except OSError:
        return "unreadable", "Could not read the snapshot or its checksum"
