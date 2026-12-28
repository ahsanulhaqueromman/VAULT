"""Scheduling - use cases: the Settings page (schedule, parallel sessions, how long logs are kept).

The rules are in domain/scheduling/rules.py; the stored values come through the SettingsStore port and the
running job through JobMonitor, so the unit tests run this against in-memory fakes. Presentation gets an
instance from config/container.py.
"""
import json

from domain.scheduling import rules


class SchedulingUseCases:
    def __init__(self, store, jobs, clock, max_workers, default_workers):
        """clock() -> aware datetime in the project time zone."""
        self.store, self.jobs, self.clock = store, jobs, clock
        self.max_workers, self.default_workers = max_workers, default_workers

    def current(self):
        """Every Settings value: the stored one or its default."""
        stored = self.store.many(rules.DEFAULTS)
        values = {k: stored.get(k, v) for k, v in rules.DEFAULTS.items()}
        if values["workers"] is None:
            values["workers"] = str(self.default_workers)
        return values

    def change_backup_tried(self):
        """{device ip: Unix time of its last change backup} (kept by the backup-on-change tick); {} when unreadable."""
        try:
            value = json.loads(self.store.many([rules.CHANGE_TRIED_KEY]).get(rules.CHANGE_TRIED_KEY) or "{}")
            return {ip: float(ts) for ip, ts in value.items()} if isinstance(value, dict) else {}
        except (TypeError, ValueError, AttributeError):
            return {}

    def settings_page(self):
        """The Settings form values plus last_run (time.time(), 0 = never), next_run ('YYYY-MM-DD HH:MM' or '')
        and running (a backup job is running)."""
        values = self.current()
        return {**values, "last_run": rules.last_run(values), "next_run": rules.next_run(values, self.clock()),
                "running": bool(self.jobs.job_running())}

    def save_settings(self, data):
        """Validate and store the Settings form (ValidationError on bad input). Turning an interval / daily
        schedule on starts counting from now; turning backup-on-change on counts changes from now on."""
        current = self.current()
        clean = rules.clean_settings(data, current, self.max_workers)
        now = self.clock().timestamp()
        clean.update(rules.starts_counting(clean, current["sched_on"], now))
        clean.update(rules.change_backup_starts(clean, current["change_backup"], now))
        self.store.put(clean)
        return clean
