import unittest
import uuid
from datetime import datetime

from application.operations.use_cases import OperationsUseCases
from domain.shared.actor import Actor
from domain.shared.errors import NotFound, OperationFailed, ValidationError

DEVICES = [(1, "core", "10.0.0.1", "cisco_ios"), (2, "edge", "10.0.0.2", "huawei"), (3, "lab", "10.0.0.3", "other")]
OUTPUT = {
    "show running-config": "hostname core\nsnmp-server community S3cret RO\n",
    "show processes cpu | include CPU utilization": "CPU utilization for five seconds: 95%/1%; one minute: 93%",
    "show environment power": "1A  PWR-1  X  OK  Good\n1B  PWR-2  Y  Bad  Bad",
    "display cpu-usage": "CPU Usage            : 12% Max: 40%",
    "display power": "PWR1  Present  AC  Supply",
}


class Inventory:
    def devices(self, ids=None):
        return [d for d in DEVICES if ids is None or d[0] in ids]


class Shell:
    def __init__(self, down=()):
        self.down, self.calls = set(down), []

    def run(self, device_id, commands):
        self.calls.append((device_id, tuple(commands)))
        if device_id in self.down:
            raise OperationFailed("SSH connection failed")
        return [(c, OUTPUT.get(c, "% Invalid input detected at '^' marker."),
                 "" if c in OUTPUT else "Device rejected the command") for c in commands]


class Jobs:
    def __init__(self):
        self.items = {}

    def create(self, kind, started_by, commands, device_ids):
        job_id = uuid.uuid4().hex[:8]
        self.items[job_id] = {"id": job_id, "kind": kind, "started_by": started_by, "commands": commands,
                              "total": len(device_ids), "finished": False, "results": []}
        return job_id

    def add_result(self, job_id, result):
        self.items[job_id]["results"].append(result)

    def finish(self, job_id):
        self.items[job_id]["finished"] = True

    def get(self, job_id):
        import copy
        return copy.deepcopy(self.items.get(job_id))

    def recent(self, limit):
        return list(self.items.values())[:limit]


class HealthStore(dict):
    def save(self, reading):
        self[reading.device_id] = reading

    def all(self):
        return list(self.values())


class InlineRunner:
    def start(self, name, work):
        work()
        return True

    def running(self, name):
        return False


class Clock:
    def now(self):
        return datetime(2026, 11, 29)


ADMIN, OPER = Actor(1, "admin", is_admin=True), Actor(2, "oper")


class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.shell, self.store, self.jobs = Shell(down={2}), HealthStore(), Jobs()
        self.uc = OperationsUseCases(Inventory(), self.shell, self.jobs, self.store, InlineRunner(), Clock(), workers=2)

    def test_show_run_masks_for_operators(self):
        job_id = self.uc.start_show([1, 2], "show running-config", OPER)
        job = self.uc.job(job_id, OPER)
        self.assertTrue(job["finished"])
        results = {r["device_id"]: r for r in job["results"]}
        self.assertFalse(results[2]["ok"])
        self.assertIn("SSH connection failed", results[2]["error"])
        self.assertNotIn("S3cret", results[1]["outputs"][0]["output"])
        self.assertIn("S3cret", self.uc.job(job_id, ADMIN)["results"][0]["outputs"][0]["output"]
                      if self.uc.job(job_id, ADMIN)["results"][0]["device_id"] == 1
                      else self.uc.job(job_id, ADMIN)["results"][1]["outputs"][0]["output"])

    def test_show_rejects_unsafe_commands_before_connecting(self):
        with self.assertRaises(ValidationError):
            self.uc.start_show([1], "show clock\nreload", OPER)
        self.assertEqual(self.shell.calls, [])
        with self.assertRaises(NotFound):
            self.uc.job("nope", OPER)

    def test_health_poll(self):
        self.assertTrue(self.uc.start_health_poll())
        self.assertNotIn(3, [c[0] for c in self.shell.calls])       # no health commands for "other"
        view = self.uc.health_overview()
        rows = {r["id"]: r for r in view["devices"]}
        self.assertEqual(rows[1]["status"], "critical")              # CPU 93 % and a bad power supply
        self.assertEqual(rows[1]["cpu"], 93.0)
        self.assertEqual(rows[2]["status"], "unreachable")
        self.assertEqual(rows[3]["status"], "unchecked")
        self.assertFalse(rows[3]["supported"])
        self.assertEqual(self.uc.health_problems(), (1, 1))

    def test_health_of_one_device(self):
        self.shell.down.clear()
        r = self.uc.check_health(DEVICES[1])
        self.assertEqual((r.cpu, r.status, r.psus), (12.0, "ok", [{"name": "PWR1", "state": "ok"}]))


if __name__ == "__main__":
    unittest.main()
