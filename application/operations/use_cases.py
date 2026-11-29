"""Operations use cases: run read-only show commands on many devices, and poll CPU / power-supply health."""
import logging
from concurrent.futures import ThreadPoolExecutor

from domain.backups.secret_masking import mask
from domain.operations import health
from domain.operations.commands import check_targets, clip, parse_commands
from domain.shared.errors import DomainError, NotFound, ValidationError

HEALTH_TASK = "health-poll"
logger = logging.getLogger("dbms")


class OperationsUseCases:
    def __init__(self, inventory, shell, jobs, health_store, runner, clock, workers=8, cpu_warn=75, cpu_critical=90):
        self.inventory, self.shell, self.jobs, self.health_store = inventory, shell, jobs, health_store
        self.runner, self.clock = runner, clock
        self.workers, self.cpu_warn, self.cpu_critical = max(1, int(workers)), cpu_warn, cpu_critical

    # ---------- show-command runner ----------
    def start_show(self, ids, text, actor):
        """Start a run of read-only commands on the chosen devices. Returns the job id."""
        commands = parse_commands(text)
        targets = self.inventory.devices(check_targets(ids))
        if not targets:
            raise ValidationError("None of the selected devices exist any more")
        job_id = self.jobs.create("show", actor.username, commands, [t[0] for t in targets])

        def work():
            try:
                self._parallel(targets, lambda device: self.jobs.add_result(job_id, self._show_one(device, commands)))
            finally:
                self.jobs.finish(job_id)
        if not self.runner.start(f"show-{job_id}", work):
            raise DomainError("Could not start the run")
        return job_id

    def job(self, job_id, actor):
        """One run with its results; outputs have secrets hidden unless the reader is an administrator."""
        job = self.jobs.get(job_id)
        if not job:
            raise NotFound("Run not found")
        if not actor.is_admin:
            for result in job["results"]:
                for out in result.get("outputs", []):
                    out["output"] = mask(out["output"]) if out.get("output") else out.get("output")
        return job

    def recent_jobs(self, limit=20):
        return self.jobs.recent(limit)

    def _show_one(self, device, commands):
        device_id, name, ip, _ = device
        base = {"device_id": device_id, "name": name, "ip": ip}
        try:
            outputs = self.shell.run(device_id, commands)
        except DomainError as exc:
            return {**base, "ok": False, "error": exc.message, "outputs": []}
        return {**base, "ok": all(not err for _, _, err in outputs), "error": "",
                "outputs": [{"command": c, "output": clip(o) if o is not None else None, "error": e}
                            for c, o, e in outputs]}

    # ---------- device health ----------
    def start_health_poll(self, ids=None):
        """Read CPU and power supplies of the chosen devices (default: all) in the background.
        False when a poll is already running."""
        targets = self.inventory.devices(check_targets(ids) if ids else None)
        targets = [t for t in targets if health.all_commands(t[3])]
        return self.runner.start(HEALTH_TASK, lambda: self._parallel(targets, self.check_health))

    def polling(self):
        return self.runner.running(HEALTH_TASK)

    def check_health(self, device):
        """Read and store one device's health. device: (id, name, ip, device_type)."""
        device_id, _, _, device_type = device
        commands, now = health.all_commands(device_type), self.clock.now()
        if not commands:
            reading = health.HealthReading(device_id, now, error="No health commands known for this device type")
        else:
            try:
                outputs = {c: o for c, o, err in self.shell.run(device_id, commands) if o is not None and not err}
                reading = health.reading(device_id, now, device_type, outputs, self.cpu_warn, self.cpu_critical)
                if reading.status == "unknown":
                    reading.error = "The device answered, but no CPU or power-supply figures were recognised"
            except DomainError as exc:
                reading = health.HealthReading(device_id, now, status="unreachable", error=exc.message)
        self.health_store.save(reading)
        return reading

    def health_overview(self):
        """{"devices": [...], "totals": {...}, "polling": bool} for the Device Health page."""
        readings = {r.device_id: r for r in self.health_store.all()}
        rows, totals = [], dict.fromkeys(("ok", "warning", "critical", "unknown", "unreachable", "unchecked"), 0)
        for device_id, name, ip, device_type in self.inventory.devices():
            r = readings.get(device_id)
            status = r.status if r else "unchecked"
            totals[status] = totals.get(status, 0) + 1
            rows.append({"id": device_id, "name": name, "ip": ip, "type": device_type, "status": status,
                         "cpu": r.cpu if r else None, "psus": r.psus if r else [],
                         "checked_at": r.checked_at if r else None, "error": r.error if r else "",
                         "supported": bool(health.all_commands(device_type))})
        rank = {"critical": 0, "warning": 1, "unreachable": 2, "unknown": 3, "ok": 4, "unchecked": 5}
        rows.sort(key=lambda row: (rank.get(row["status"], 9), -(row["cpu"] or 0), (row["name"] or "").lower()))
        return {"devices": rows, "totals": totals, "polling": self.polling(),
                "thresholds": {"warning": self.cpu_warn, "critical": self.cpu_critical}}

    def health_problems(self):
        """(devices with a failed power supply, devices with CPU at or above the critical level)."""
        readings = self.health_store.all()
        return (sum(1 for r in readings if any(p.get("state") == "failed" for p in r.psus)),
                sum(1 for r in readings if r.cpu is not None and r.cpu >= self.cpu_critical))

    # ---------- helpers ----------
    def _parallel(self, targets, work):
        if not targets:
            return
        with ThreadPoolExecutor(max_workers=min(self.workers, len(targets))) as pool:
            for target, future in [(t, pool.submit(work, t)) for t in targets]:
                try:
                    future.result()
                except Exception:                    # one device must never stop the others
                    logger.exception("Operation failed on device %s", target[0])
