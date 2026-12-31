"""Backups - ports: the backup files, the backup jobs and the reports as the use cases see them. Infrastructure
implements them (infrastructure/backups/selectors.py, services.py, backup_jobs.py, change_reports.py,
summary_report.py); config/container.py hands them in."""
from typing import Protocol


class BackupQueries(Protocol):
    def job_progress(self, job_id: str) -> dict: ...

    def job_page(self, paging, retry) -> dict: ...

    def export_logs(self, status, period, q): ...

    def log_page(self, status, period, q, paging) -> dict: ...

    def job_history(self, limit: int = 200) -> dict: ...

    def log_rows(self, status, period, q, limit: int) -> list: ...

    def log_summary(self, status, period, q) -> dict: ...

    def alerts(self) -> dict: ...

    def notifications(self) -> list: ...                 # backup / device problems, for everyone

    def backup_page(self, paging, query, focus, names_only=False) -> dict: ...

    def backup_overview(self) -> list: ...

    def folder_versions(self, device: str) -> list: ...

    def device_tree(self, device_id: int) -> dict: ...

    def verify_version(self, device: str, filename: str) -> tuple: ...

    def version_path(self, device: str, filename: str): ...      # the file on disk (NotFound when missing)

    def version_bytes(self, device: str, filename: str) -> bytes: ...

    def version_text(self, device: str, filename: str, masked: bool = False) -> str: ...

    def version_diff(self, device: str, a: str, b: str, masked: bool = False) -> str: ...

    def zip_selected(self, names: list, every_version: bool, masked: bool = False) -> tuple: ...   # (file, count)

    def zip_all_latest(self, masked: bool = False) -> tuple: ...

    def compliance_rows(self) -> list: ...

    # Config search: (folder, file info, text) of every saved version, newest first (info["newest"]);
    # devices in `skip` are not read further
    def all_configs(self, masked: bool = False, skip=()): ...


class BackupActions(Protocol):
    def start_manual_backup(self, ids: list, force_ssh: bool, started_by: str, *, confirmed_address=None) -> tuple: ...    # (job id, count)

    def stop_backup(self): ...                                                                 # the job id

    def delete_version(self, device: str, filename: str) -> None: ...

    def delete_device_backups(self, device: str) -> tuple: ...       # (folder name, files deleted)

    def delete_selected_backups(self, names: list) -> tuple: ...     # (folders, files deleted)

    def delete_all_backups(self) -> int: ...

    def review_change(self, change_id: int, username: str): ...      # {ip, name, file} or None

    def review_all_changes(self, username: str) -> int: ...


class BackupJobs(Protocol):
    def running_job(self) -> dict: ...


class ChangeReports(Protocol):
    def change_report(self, months=None, start=None, end=None, *, paging=None, query="", only_changes=False) -> dict: ...


class SummaryReport(Protocol):
    def build_pdf(self, period: str, show_users: bool = True) -> tuple: ...   # (pdf bytes, file name)


class RadiusNotices(Protocol):
    """What the Backups screens show from RADIUS; may raise Unavailable when its database is down."""
    def admin_event_window(self, window): ...

    def admin_events(self, limit: int = 500) -> list: ...      # AuditEntry values

    def limit_diagnostic(self, hours: int = 24) -> tuple[str, list]: ...
