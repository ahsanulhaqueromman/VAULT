"""Monitoring - ports: what the Dashboard reads from the other features and the server. Infrastructure implements
them (infrastructure/monitoring/adapters.py). Devices come through domain/devices/ports.py DeviceDirectory."""
from typing import Callable, Iterable, Optional, Protocol


class BackupStats(Protocol):
    def results_per_day(self, days) -> dict: ...                  # {"YYYY-MM-DD": {"ok", "same", "bad"}}

    def job_is_running(self) -> bool: ...

    def close_stale_jobs(self) -> None: ...                       # a job whose process died is not shown as running

    def last_job(self) -> Optional[dict]: ...                      # the newest run, None before the first

    def last_failure_messages(self, ips: Iterable[str]) -> dict: ...   # {ip: message of its newest failure}

    def retry_count(self) -> int: ...                             # devices waiting for an automatic retry

    def recent_changes(self, limit: int) -> list: ...             # [{ip, name, ts}] newest first

    def changes_to_review(self, limit: int) -> tuple: ...         # ([{id, ip, name, file, previous, added, ...}], total)

    def recovery_points(self) -> dict: ...  # {device_id: latest collection, snapshot and check}

    def newest_good(self, ips=None) -> dict: ...                  # {ip: time of its newest saved / unchanged backup}


class ServerHealth(Protocol):
    def disk_usage(self) -> Optional[tuple]: ...                  # (total, used, free) bytes where backups live

    def database(self) -> dict: ...                               # {engine, name, bytes or None}

    def backup_dir_exists(self) -> bool: ...


class PingMonitor(Protocol):
    def device_state(self, device_id: int) -> tuple[Optional[bool], Optional[float]]: ...  # up, down since (Unix seconds)

    def latest(self) -> Optional[dict]: ...                       # {device id: {up, ms}} of the last sweep, or None

    def sweeps(self, hours: int) -> list: ...                     # [(ts, total, up, avg_ms)] oldest first

    def ping(self, ids: Iterable[int]) -> dict: ...               # {device id: {up, ms}}; no ids = latest sweep

    def fail_sweeps(self) -> dict: ...                            # {device id: failed sweeps in a row}

    def down_since(self) -> dict: ...                             # {device id: first observed down, Unix seconds}


class RadiusAccess(Protocol):
    def summary(self, hours: int) -> dict: ...                    # device logins + "violations"; Unavailable if down


class Cache(Protocol):
    def remember(self, key: str, seconds: int, compute: Callable): ...   # cached value, else compute() and keep it
