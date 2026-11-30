"""Monitoring: the Dashboard rules and use cases, with in-memory ports (no database, no ping, no cache server)."""
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from application.monitoring.use_cases import DashboardUseCases
from domain.monitoring import rules
from domain.shared.errors import Unavailable

BD = timezone(timedelta(hours=6))
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=BD)
GB = 1024 ** 3


class Devices:
    rows = [SimpleNamespace(id=1, name="sw1", ip="10.0.0.1"), SimpleNamespace(id=2, name="sw2", ip="10.0.0.2")]

    def devices_with_pks(self, ids):
        return [d for d in self.rows if d.id in ids]

    def devices_with_ips(self, ips):
        return [d for d in self.rows if d.ip in ips]

    def failing_devices(self):
        return [{"id": 2, "name": "sw2", "ip": "10.0.0.2", "last_status": "FAILED", "last_run": NOW}]

    def type_and_status(self):
        return [("cisco_ios", "SUCCESS"), ("huawei", "FAILED"), ("mystery", "")]


class Backups:
    closed = 0

    def results_per_day(self, days):
        return {d.isoformat(): {"ok": 1, "same": 0, "bad": 0} for d in days}

    def job_is_running(self):
        return False

    def close_stale_jobs(self):
        self.closed += 1

    def last_job(self):
        return None

    def last_failure_messages(self, ips):
        return {"10.0.0.2": "Authentication failed " * 20}

    def retry_count(self):
        return 1

    def recent_changes(self, limit):
        return [{"ip": "10.0.0.1", "name": "sw1", "ts": "2026-11-30 10:00:00"}, {"ip": "10.9.9.9", "name": "x", "ts": ""}]


class Health:
    def disk_usage(self):
        return 100 * GB, 90 * GB, 10 * GB

    def database(self):
        return {"engine": "PostgreSQL", "name": "vault", "bytes": 1234}

    def backup_dir_exists(self):
        return True


class Pings:
    def __init__(self, latest=None):
        self._latest = latest

    def latest(self):
        return self._latest

    def sweeps(self, hours):
        return [(NOW - timedelta(minutes=i), 2, 2 - (i % 2), 3.0) for i in range(10, 0, -1)]

    def ping(self, ids):
        return {"asked": sorted(ids)}


class Radius:
    def __init__(self, down=False):
        self.down = down

    def summary(self, hours):
        if self.down:
            raise Unavailable("down")
        return {"accepted": 4, "violations": 0}


class Cache:
    def __init__(self):
        self.store, self.computed = {}, 0

    def remember(self, key, seconds, compute):
        if key not in self.store:
            self.computed += 1
            self.store[key] = compute()
        return self.store[key]


class Scheduling:
    def current(self):
        return {"sched_on": "1", "sched_mode": "semimonthly", "sched_days": "1,15", "sched_at": "02:00",
                "sched_last": "0", "log_retention_months": "12"}


class SessionLog:
    def active_sessions(self):
        return [{"key": "k", "username": "alice", "device": "sw1", "device_ip": "10.0.0.1", "source_ip": "192.0.2.7",
                 "start": NOW - timedelta(minutes=3), "last": NOW, "commands": 2, "changes": 0}]

    def receiver_status(self):
        return {"running": True, "seen": True, "heartbeat": NOW}


def make(latest=None, radius_down=False):
    return DashboardUseCases(Devices(), Backups(), Health(), Pings(latest), Radius(radius_down), Cache(),
                             Scheduling(), SessionLog(), clock=lambda: NOW, ping_seconds=60)


class RuleTests(unittest.TestCase):
    def test_disk_levels(self):
        self.assertEqual(rules.disk_status(100 * GB, 1 * GB), "critical")
        self.assertEqual(rules.disk_status(100 * GB, 10 * GB), "warning")
        self.assertEqual(rules.disk_status(100 * GB, 50 * GB), "ok")
        self.assertEqual(rules.disk_summary(None)["status"], "unknown")
        self.assertEqual(rules.disk_summary((100 * GB, 90 * GB, 10 * GB))["used_percent"], 90.0)

    def test_thin_out_keeps_the_newest_sweep(self):
        rows = [(i, 10, 10 - (i % 2), 1.0) for i in range(1000)]
        out = rules.thin_out(rows, points=50)
        self.assertLessEqual(len(out), 50)
        self.assertEqual(out[-1], rows[-1])
        self.assertEqual(rules.thin_out([]), [])

    def test_inventory_counts(self):
        vendors, status, total = rules.inventory_counts([("a", "SUCCESS"), ("a", "FAILED"), ("b", "")],
                                                        lambda t: t.upper())
        self.assertEqual((vendors, status["NONE"], status["FAILED"], total), ([("A", 2), ("B", 1)], 1, 1, 3))


class UseCaseTests(unittest.TestCase):
    def test_dashboard_for_an_administrator(self):
        uc = make(latest={"1": {"up": True}, "2": {"up": False}})
        data = uc.dashboard(show_internals=True)
        self.assertEqual(uc.backups.closed, 1)
        self.assertEqual(len(data["days"]), 14)
        self.assertEqual(data["total"], 3)
        self.assertEqual(data["status"], {"SUCCESS": 1, "UNCHANGED": 0, "FAILED": 1, "NONE": 1})
        self.assertEqual(data["next_run"], "2026-12-01 02:00")
        self.assertEqual((data["health"]["disk"]["status"], data["health"]["retention_months"]), ("warning", 12))
        att = data["attention"]
        self.assertEqual((att["offline_count"], [d["name"] for d in att["offline"]]), (1, ["sw2"]))
        self.assertEqual((len(att["failed"][0]["message"]), att["retry_count"]), (160, 1))
        self.assertEqual([c["id"] for c in data["changes"]], [1, None])
        self.assertEqual(data["access"], {"accepted": 4, "violations": 0})
        self.assertEqual((data["ssh"]["count"], data["ssh"]["rows"][0]["for_s"], data["ssh"]["rows"][0]["id"]),
                         (1, 180, 1))
        self.assertEqual(data["health"]["syslog"]["running"], True)

    def test_dashboard_hides_internals_from_others(self):
        data = make().dashboard(show_internals=False)
        self.assertEqual((data["access"], data["ssh"], data["health"]["syslog"]), (None, None, None))
        self.assertEqual((data["health"]["database_engine"], data["health"]["database_name"]), ("Database", ""))
        self.assertIsNone(data["attention"]["offline_count"])        # no sweep yet

    def test_radius_down_hides_the_card_and_is_cached(self):
        uc = make(radius_down=True)
        self.assertIsNone(uc.device_access())
        self.assertIsNone(uc.device_access())
        self.assertEqual(uc.cache.computed, 1)

    def test_ping_passes_the_ids(self):
        self.assertEqual(make().ping({3, 1}), {"asked": [1, 3]})


if __name__ == "__main__":
    unittest.main()
