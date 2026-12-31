"""Private, disk-bounded FIFO for parsed syslog batches.

SQLite commits precede PostgreSQL delivery. A stable stream ID and a monotonically
increasing sequence let PostgreSQL apply each *committed spool batch* once, even
if the process dies after the server commits but before the local acknowledge.
This is not an exactly-once network transport; uncheckpointed packets can be lost.
"""
import json
import os
import sqlite3
import stat
import uuid
from datetime import datetime
from pathlib import Path

from domain.commandlog.syslog_parsers import redact_command


class SpoolError(RuntimeError):
    """The spool is unavailable; never bypass its FIFO with newer writes."""


class SpoolFull(SpoolError):
    """The configured local disk budget is exhausted."""


def _private_file(path):
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if path.is_symlink():
        raise SpoolError("Refusing a symbolic link in the syslog spool")
    fd = os.open(path, flags, 0o600)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
        os.close(fd)
        raise SpoolError("The syslog spool files must be private, service-owned regular files")
    return fd


def _lock_file(fd):
    """One receiver per spool, including across process restarts."""
    try:
        if os.name == "posix":
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif os.name == "nt":
            import msvcrt
            if not os.fstat(fd).st_size:
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            raise SpoolError("Unsupported local spool locking platform")
    except OSError as exc:
        raise SpoolError("Another receiver owns the syslog spool") from exc


def _encode(batch):
    # Never spool raw packets. Redact again at the durable storage boundary
    # in case a future parser returns a command/sample it did not mask.
    # Whitelist just the stored fields; even a future parser's raw message
    # or auxiliary metadata must not leak onto the durable queue.
    safe = {key: batch[key] for key in ("captured_at", "rejected", "rejected_ip", "dropped")}
    safe["events"] = [
        dict({key: e[key] for key in ("at", "device_ip", "username", "source_ip", "kind", "result", "vendor")},
             command=redact_command(e.get("command") or ""))
        for e in batch.get("events", [])
    ]
    safe["alarms"] = [
        dict({key: a[key] for key in ("at", "device_ip", "kind", "part", "state")},
             text=redact_command(a.get("text") or "", 300))
        for a in batch.get("alarms", [])
    ]
    safe["stats"] = {ip: dict(received=s["received"], recognized=s["recognized"],
                             sample=redact_command(s.get("sample") or "", 500), hostname=(s.get("hostname") or "")[:64])
                     for ip, s in batch.get("stats", {}).items()}

    def encode_datetime(value):
        if isinstance(value, datetime):
            return value.isoformat()
        raise TypeError("Unsupported syslog spool value")

    return json.dumps(safe, ensure_ascii=False, separators=(",", ":"), default=encode_datetime).encode("utf-8")


class DurableSpool:
    """One persistent stream, one local writer, strictly FIFO delivery.

    The SQLite main file is capped by max_page_count; its transient DELETE-mode
    rollback journal may consume up to another database-sized allocation. No
    WAL can grow without checkpointing and consumed pages are reused.
    """

    def __init__(self, directory, max_bytes):
        if not isinstance(max_bytes, int) or max_bytes < 65536:
            raise ValueError("Syslog spool must have at least 64 KiB")
        self.directory = Path(directory)
        self.max_bytes = max_bytes
        self.db = None
        self.lock_fd = None
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = self.directory.lstat()
            if (not stat.S_ISDIR(info.st_mode)
                    or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
                raise SpoolError("The syslog spool directory must be private (0700) and service-owned")
            self.lock_fd = _private_file(self.directory / "receiver.lock")
            _lock_file(self.lock_fd)
            db_path = self.directory / "pending.sqlite3"
            os.close(_private_file(db_path))
            # SQLite may reopen its own rollback journal after a crash. A
            # journal left on disk must satisfy the same private-file policy.
            journal = db_path.with_name(db_path.name + "-journal")
            if journal.exists() or journal.is_symlink():
                os.close(_private_file(journal))
            self.db = sqlite3.connect(db_path, timeout=1.0)
            mode = self.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if mode.lower() != "delete":
                raise SpoolError("Could not enable bounded rollback journal mode for syslog spool")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA secure_delete=ON")
            self.db.execute("PRAGMA journal_size_limit=0")
            self.db.execute("PRAGMA temp_store=MEMORY")
            size = self.db.execute("PRAGMA page_size").fetchone()[0]
            cap = max_bytes // size
            actual = self.db.execute("PRAGMA max_page_count=%d" % cap).fetchone()[0]
            if actual > cap:
                # Never trim pending audit data to accommodate an accidental
                # configuration shrink. Keep the old budget until drained.
                raise SpoolError("Existing syslog spool exceeds the configured size; restore its prior budget")
            with self.db:
                self.db.execute("""CREATE TABLE IF NOT EXISTS meta (
                    id INTEGER PRIMARY KEY CHECK (id=1), stream TEXT NOT NULL,
                    rejected INTEGER NOT NULL DEFAULT 0, rejected_ip TEXT NOT NULL DEFAULT '',
                    dropped INTEGER NOT NULL DEFAULT 0)""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS batches (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB NOT NULL)""")
                self.db.execute("INSERT OR IGNORE INTO meta (id, stream) VALUES (1, ?)", (uuid.uuid4().hex,))
            self.stream = self.db.execute("SELECT stream FROM meta WHERE id=1").fetchone()[0]
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @staticmethod
    def _storage_error(exc):
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            return SpoolFull("Syslog spool disk budget exhausted")
        return SpoolError("Syslog spool I/O could not complete")

    def append(self, batch):
        """Persist a batch and any overflow counters atomically, then return its sequence."""
        try:
            with self.db:
                row = self.db.execute("SELECT rejected, rejected_ip, dropped FROM meta WHERE id=1").fetchone()
                saved_rejected, saved_ip, saved_dropped = row
                batch = dict(batch)
                batch["rejected"] = batch.get("rejected", 0) + saved_rejected
                batch["dropped"] = batch.get("dropped", 0) + saved_dropped
                batch["rejected_ip"] = batch.get("rejected_ip") or saved_ip
                if not (batch.get("events") or batch.get("stats") or batch.get("alarms")
                        or batch["rejected"] or batch["dropped"]):
                    return None
                payload = _encode(batch)
                if len(payload) > self.max_bytes:
                    raise SpoolFull("One syslog batch exceeds the configured disk budget")
                cur = self.db.execute("INSERT INTO batches(payload) VALUES (?)", (payload,))
                self.db.execute("UPDATE meta SET rejected=0, rejected_ip='', dropped=0 WHERE id=1")
                return cur.lastrowid
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def note_loss(self, *, rejected=0, rejected_ip="", dropped=0):
        """Reserve tiny durable counters when a full spool cannot fit a new batch."""
        if not (rejected or dropped):
            return
        try:
            with self.db:
                self.db.execute("""UPDATE meta SET rejected=rejected+?, dropped=dropped+?,
                    rejected_ip=CASE WHEN ?<>'' THEN ? ELSE rejected_ip END WHERE id=1""",
                                (rejected, dropped, rejected_ip, rejected_ip))
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def peek(self):
        """Return the oldest batch without removing it. Malformed data fails closed."""
        try:
            row = self.db.execute("SELECT seq, payload FROM batches ORDER BY seq LIMIT 1").fetchone()
            return None if row is None else (row[0], json.loads(row[1]))
        except (sqlite3.Error, ValueError) as exc:
            raise SpoolError("Could not read the oldest syslog spool batch; preserve the spool for recovery") from exc

    def acknowledge(self, seq):
        """Call only after successful database commit (including a duplicate receipt)."""
        try:
            with self.db:
                self.db.execute("DELETE FROM batches WHERE seq=? AND seq=(SELECT MIN(seq) FROM batches)", (seq,))
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def has_pending(self):
        try:
            return self.db.execute("SELECT 1 FROM batches LIMIT 1").fetchone() is not None
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def has_losses(self):
        try:
            return bool(self.db.execute("SELECT rejected OR dropped FROM meta WHERE id=1").fetchone()[0])
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc
