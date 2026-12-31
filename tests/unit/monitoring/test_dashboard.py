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

    def backup_inventory(self):
        return list(self.rows)

    def devices_with_pks(self, ids):
        return [d for d in self.rows if d.id in ids]

    def devices_with_ips(self, ips):
        return [d for d in self.rows if d.ip in ips]

    def maintenance_ids(self):
        return set()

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

    def newest_good(self, ips=None):
        return {"10.0.0.1": NOW - timedelta(hours=30)}               # sw2 was never backed up

    def recovery_points(self):
        return {1: dict(ip="10.0.0.1", collected_at=NOW - timedelta(hours=30), state="unknown")}

    def recent_changes(self, limit):
        return [{"ip": "10.0.0.1", "name": "sw1", "ts": "2026-11-30 10:00:00"}, {"ip": "10.9.9.9", "name": "x", "ts": ""}]

    def changes_to_review(self, limit):
        rows = [{"id": 3, "ip": "10.0.0.2", "name": "sw2", "file": "b.txt", "previous": "a.txt", "added": 2,
                 "removed": 0, "changed_by": "bob", "at": NOW}]
        return rows[:limit], 4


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

    def fail_sweeps(self):
        return {2: 5}

    def down_since(self):
        return {}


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

    def last_changes(self):
        return {"10.0.0.1": (NOW - timedelta(hours=2), "alice"), "10.0.0.2": (NOW - timedelta(hours=1), "bob")}

    def change_state(self, since, ips=None):
        return {ip: [ts] for ip, (ts, _user) in self.last_changes().items()}, {}, set()

    def hardware_alarms(self, limit):
        return {"count": 2, "rows": [{"id": 7, "device_ip": "10.0.0.2", "name": "sw2", "kind": "power", "part": "1",
                                      "label": "Power supply 1", "severity": "critical", "text": "", "count": 1,
                                      "first_at": NOW, "last_at": NOW},
                                     {"id": 8, "device_ip": "10.9.9.9", "name": "", "kind": "cpu", "part": "",
                                      "label": "CPU", "severity": "warning", "text": "", "count": 1,
                                      "first_at": NOW, "last_at": NOW}][:limit]}


    def break_glass(self, limit, *, separate_users):
        return {"separate": {"users": separate_users, "rows": [], "count": 0},
                "count": 1, "rows": [{"id": 4, "device_ip": "10.0.0.1", "name": "sw1", "username": "admin",
                                      "source_ip": "192.0.2.9", "at": NOW}]}


class BrokenAlarms(SessionLog):
    def hardware_alarms(self, limit):
        raise RuntimeError("database down")

    def break_glass(self, limit, *, separate_users):
        raise RuntimeError("database down")


def make(latest=None, radius_down=False, session_log=None):
    return DashboardUseCases(Devices(), Backups(), Health(), Pings(latest), Radius(radius_down), Cache(),
                             Scheduling(), session_log or SessionLog(), clock=lambda: NOW, ping_seconds=60)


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


    def test_recent_collection_never_proves_snapshot_integrity(self):
        devices = [(1, "edge", "192.0.2.1")]
        point = dict(ip=devices[0][2], checked_at=NOW, captured_at=NOW - timedelta(days=50), state="verified")
        for update, expected in [
            ({}, "verified"), ({"checked_at": None}, "unknown"),
            ({"checked_at": NOW - timedelta(minutes=31)}, "stale"),
            ({"ip": "192.0.2.2"}, "unknown"), ({"state": "mismatch"}, "invalid"),
            ({"state": "incomplete"}, "invalid"), ({"state": "missing"}, "missing"),
            ({"state": "unverified"}, "unverified"), ({"state": "unreadable"}, "unknown")
        ]:
            with self.subTest(change=update):
                result = rules.recovery_summary(devices, {1: {**point, **update}}, NOW)
                self.assertEqual(result["counts"][expected], 1)
                self.assertEqual(sum(result["counts"].values()), 1)
                self.assertEqual(bool(result["oldest_snapshot"]), expected == "verified")

    def test_dashboard_separates_successful_collection_from_deleted_file(self):
        uc = make()
        uc.backups.recovery_points = lambda: {1: dict(ip="10.0.0.1", state="missing", checked_at=NOW,
                                                    collected_at=NOW - timedelta(hours=30))}
        age = uc.dashboard(False)["age"]
        self.assertEqual(age["buckets"]["week"], 1)
        self.assertEqual(age["recovery"]["counts"]["verified"], 0)
        self.assertEqual(age["recovery"]["counts"]["missing"], 1)
        self.assertEqual(age["recovery"]["counts"]["unknown"], 1)

    def test_paused_device_is_not_missing_backup_or_removed_from_inventory(self):
        uc = make()
        uc.devices = Devices()
        uc.devices.rows = [SimpleNamespace(id=1, name="sw1", ip="10.0.0.1", backup_enabled=True),
                           SimpleNamespace(id=2, name="sw2", ip="10.0.0.2", backup_enabled=False)]
        uc.devices.type_and_status = lambda: [("cisco_ios", "SUCCESS"), ("huawei", "PAUSED")]
        data = uc.dashboard(False)
        self.assertEqual(data["total"], 2)
        self.assertEqual(data["status"]["PAUSED"], 1)
        self.assertEqual(data["status"]["FAILED"], 0)
        self.assertEqual(data["age"]["paused"], 1)
        self.assertEqual(data["age"]["buckets"]["never"], 0)
        self.assertEqual(data["age"]["recovery"]["total"], 1)

    def test_missing_storage_overrides_a_previous_successful_check(self):
        uc = make()
        uc.backups.recovery_points = lambda: {1: dict(ip="10.0.0.1", state="verified", checked_at=NOW,
                                                    collected_at=NOW, captured_at=NOW)}
        uc.health.backup_dir_exists = lambda: False
        age = uc.dashboard(False)["age"]
        self.assertEqual(age["buckets"]["day"], 1)
        result = age["recovery"]
        self.assertEqual(result["counts"]["unknown"], 2)
        self.assertEqual(result["counts"]["verified"], 0)

    def test_backup_age_buckets_and_oldest(self):
        devices = [(1, "a", "10.0.0.1"), (2, "b", "10.0.0.2"), (3, "c", "10.0.0.3"), (4, "d", "10.0.0.4"),
                   (5, "e", "10.0.0.5")]
        good = {"10.0.0.1": NOW - timedelta(hours=3), "10.0.0.2": NOW - timedelta(days=5),
                "10.0.0.3": NOW - timedelta(days=20), "10.0.0.4": NOW - timedelta(days=90)}
        out = rules.backup_age(devices, good, NOW)
        self.assertEqual(out["buckets"], {"day": 1, "week": 1, "month": 1, "older": 1, "never": 1})
        self.assertEqual([(r["name"], r["days"]) for r in out["oldest"]],
                         [("e", None), ("d", 90), ("c", 20), ("b", 5)])   # a (3 hours) is not old

    def test_response_times(self):
        self.assertIsNone(rules.response_times(None))
        latest = {str(i): {"up": True, "ms": float(i * 10)} for i in range(1, 41)}
        latest["99"] = {"up": False, "ms": None}
        out = rules.response_times(latest)
        self.assertEqual((out["answered"], out["median_ms"], out["p95_ms"], out["slow"]), (40, 205.0, 390.0, 21))
        pair = {"1": {"up": True, "ms": 1}, "2": {"up": True, "ms": 99}}
        self.assertEqual(rules.response_times(pair)["median_ms"], 50.0)
        self.assertEqual(out["slowest"][0], (40, 400.0))
        self.assertEqual(len(out["slowest"]), rules.SHOW)
        self.assertEqual(rules.response_times({"1": {"up": False}})["answered"], 0)

    def test_changed_after_backup(self):
        changes = {"a": (NOW, "u1"), "b": (NOW - timedelta(days=2), "u2"), "c": (NOW - timedelta(hours=1), "u3")}
        good = {"a": NOW - timedelta(hours=1), "b": NOW - timedelta(days=1)}
        out = rules.changed_after_backup(changes, good)
        self.assertEqual([(r["ip"], r["user"]) for r in out], [("a", "u1"), ("c", "u3")])   # b was backed up after

    def test_down_for(self):
        self.assertEqual((rules.down_for(5, 60), rules.down_for(0, 60), rules.down_for(3, 0)), (300, None, None))


class UseCaseTests(unittest.TestCase):
    def test_live_counts_use_all_sessions_before_limiting_rows(self):
        log = SessionLog()
        sample, = log.active_sessions()
        log.active_sessions = lambda: [dict(sample, username=f"user{i}", device_ip=f"192.0.2.{i}")
                                       for i in range(1, 208)]
        card = make(session_log=log).active_sessions()
        self.assertEqual((card["count"], card["users"], card["devices"]), (207, 207, 207))
        self.assertEqual(len(card["rows"]), rules.SHOW)

    def test_dashboard_for_an_administrator(self):
        uc = make(latest={"1": {"up": True}, "2": {"up": False}})
        data = uc.dashboard(show_internals=True)
        self.assertEqual(uc.backups.closed, 1)
        self.assertEqual(len(data["days"]), 14)
        self.assertEqual(data["total"], 3)
        self.assertEqual(data["status"], {"SUCCESS": 1, "UNCHANGED": 0, "FAILED": 1, "NONE": 1})
        self.assertEqual(data["next_run"], "2026-12-01 02:00")
        self.assertEqual((data["sched_on"], data["change_on"], data["change_wait_min"]), (True, False, 10))
        self.assertEqual((data["health"]["disk"]["status"], data["health"]["retention_months"]), ("warning", 12))
        att = data["attention"]
        self.assertEqual((att["offline_count"], [d["name"] for d in att["offline"]]), (1, ["sw2"]))
        self.assertEqual((len(att["failed"][0]["message"]), att["retry_count"]), (160, 1))
        self.assertEqual([c["id"] for c in data["changes"]], [1, None])
        self.assertEqual(data["access"], {"accepted": 4, "violations": 0})
        self.assertEqual((data["ssh"]["count"], data["ssh"]["rows"][0]["for_s"], data["ssh"]["rows"][0]["id"]),
                         (1, 180, 1))
        self.assertEqual(data["health"]["syslog"]["running"], True)
        self.assertEqual(att["offline"][0]["down_s"], 300)
        self.assertEqual(data["age"]["buckets"], {"day": 0, "week": 1, "month": 0, "older": 0, "never": 1})
        self.assertEqual([(r["ip"], r["user"], r["id"]) for r in data["unsaved"]["rows"]],
                         [("10.0.0.2", "bob", 2), ("10.0.0.1", "alice", 1)])
        self.assertEqual(data["rtt"]["answered"], 0)                   # the fake sweep has no times

    def test_changed_devices_show_when_backup_on_change_backs_them_up(self):
        class On(Scheduling):
            def current(self):
                return {**super().current(), "change_backup": "1", "change_backup_since": "0"}

            def change_backup_tried(self):
                return {}

        class Log(SessionLog):
            seen_ips = []

            def last_changes(self):
                return {"10.0.0.2": (NOW - timedelta(minutes=4), "bob")}

            def change_state(self, since, ips=None):
                self.seen_ips.append(ips)
                return {"10.0.0.2": [NOW - timedelta(minutes=4)]}, {}, set()

        log = Log()
        uc = DashboardUseCases(Devices(), Backups(), Health(), Pings(None), Radius(), Cache(), On(), log,
                               clock=lambda: NOW, ping_seconds=60)
        row = uc.unsaved_changes()["rows"][0]
        self.assertEqual(log.seen_ips, [{"10.0.0.2"}, {"10.0.0.2"}])
        self.assertEqual((row["backup"]["in_s"], row["backup"]["why"]), (360, "quiet"))   # 10 min after the change
        self.assertEqual(row["backup"]["at"], NOW + timedelta(minutes=6))
        self.assertIsNone(make().unsaved_changes()["rows"][0]["backup"])                 # the switch is off

    def test_a_device_being_backed_up_is_not_shown_as_a_failed_try(self):
        started = (NOW - timedelta(seconds=20)).timestamp()

        class On(Scheduling):
            def current(self):
                return {**super().current(), "change_backup": "1", "change_backup_since": "0",
                        "change_backup_last": str(started)}

            def change_backup_tried(self):
                return {"10.0.0.2": started}

        class Log(SessionLog):
            def last_changes(self):
                return {"10.0.0.2": (NOW - timedelta(minutes=12), "bob")}

            def change_state(self, since, ips=None):
                return {"10.0.0.2": [NOW - timedelta(minutes=12)]}, {}, set()

        class Running(Backups):
            def job_is_running(self):
                return True

        def plan(backups):
            uc = DashboardUseCases(Devices(), backups, Health(), Pings(None), Radius(), Cache(), On(), Log(),
                                   clock=lambda: NOW, ping_seconds=60)
            return uc.unsaved_changes()["rows"][0]["backup"]

        self.assertEqual((plan(Running())["in_s"], plan(Running())["why"]), (0, "running"))
        self.assertEqual(plan(Backups())["why"], "retry")          # the job ended and the device has no new backup

        class Done(Backups):
            def newest_good(self, ips=None):
                return {"10.0.0.2": NOW - timedelta(seconds=5)}

        self.assertEqual(DashboardUseCases(Devices(), Done(), Health(), Pings(None), Radius(), Cache(), On(), Log(),
                                           clock=lambda: NOW, ping_seconds=60).unsaved_changes()["count"], 0)

    def test_a_save_after_the_backup_is_not_a_change_to_back_up(self):
        class Log(SessionLog):
            def last_changes(self):     # the newest change event is a write memory after the backup
                return {"10.0.0.1": (NOW - timedelta(hours=1), "alice")}

            def change_state(self, since, ips=None):
                return {"10.0.0.1": [NOW - timedelta(days=6)]}, {"10.0.0.1": NOW - timedelta(hours=1)}, set()

        class Backed(Backups):
            def newest_good(self, ips=None):
                return {"10.0.0.1": NOW - timedelta(days=2)}

        uc = DashboardUseCases(Devices(), Backed(), Health(), Pings(None), Radius(), Cache(), Scheduling(), Log(),
                               clock=lambda: NOW, ping_seconds=60)
        self.assertEqual(uc.unsaved_changes()["count"], 0)

    def test_dashboard_hides_internals_from_others(self):
        data = make().dashboard(show_internals=False)
        self.assertEqual((data["access"], data["ssh"], data["health"]["syslog"], data["unsaved"]),
                         (None, None, None, None))
        self.assertIsNone(data["rtt"])                                  # no sweep yet
        self.assertEqual((data["health"]["database_engine"], data["health"]["database_name"]), ("Database", ""))
        self.assertIsNone(data["attention"]["offline_count"])        # no sweep yet

    def test_radius_down_hides_the_card_and_is_cached(self):
        uc = make(radius_down=True)
        self.assertIsNone(uc.device_access())
        self.assertIsNone(uc.device_access())
        self.assertEqual(uc.cache.computed, 1)

    def test_hardware_alarms_in_needs_attention(self):
        hw = make().dashboard(show_internals=False)["attention"]["hardware"]
        self.assertEqual(hw["count"], 2)
        self.assertEqual([(r["label"], r["id"], r["device_id"]) for r in hw["rows"]],
                         [("Power supply 1", 7, 2), ("CPU", 8, None)])     # id stays the alarm's (Dismiss)
        self.assertIsNone(make(session_log=BrokenAlarms()).hardware_alarms())   # unreadable: the card still works

    def test_newest_offline_devices_selected_before_limiting(self):
        uc = make(latest={str(i): {"up": False} for i in range(1, 10)})
        uc.devices.rows = [SimpleNamespace(id=i, name=f"sw{i}", ip=f"10.0.0.{i}") for i in range(1, 10)]
        uc.pings.down_since = lambda: {i: NOW.timestamp() - (10 - i) * 60 for i in range(3, 10)}
        att = uc.attention()
        self.assertEqual(att["offline_count"], 9)
        self.assertEqual([r["id"] for r in att["offline"]], [9, 8, 7, 6, 5, 2])
        self.assertEqual(att["offline"][0]["ts"], NOW - timedelta(minutes=1))
        self.assertEqual(att["offline"][-1]["ts"], NOW - timedelta(minutes=5))
        self.assertEqual(att["offline"][0]["down_s"], 60)

    def test_logins_without_radius_only_for_administrators(self):
        bg = make().dashboard(show_internals=True)["break_glass"]
        self.assertEqual((bg["count"], bg["rows"][0]["id"], bg["rows"][0]["device_id"]), (1, 4, 1))
        self.assertIsNone(make().dashboard(show_internals=False)["break_glass"])
        self.assertIsNone(make(session_log=BrokenAlarms()).break_glass())

    def test_changes_to_review_in_needs_attention(self):
        rv = make().dashboard(show_internals=False)["attention"]["review"]
        self.assertEqual((rv["count"], rv["rows"][0]["id"], rv["rows"][0]["device_id"], rv["rows"][0]["what"]),
                         (4, 3, 2, "+2 / -0 lines"))

    def test_ping_passes_the_ids(self):
        self.assertEqual(make().ping({3, 1}), {"asked": [1, 3]})

    def test_ping_refuses_more_ids_than_a_page_needs(self):
        from domain.monitoring.rules import PING_IDS_MAX
        from domain.shared.errors import ValidationError
        self.assertEqual(len(make().ping(set(range(PING_IDS_MAX)))["asked"]), PING_IDS_MAX)
        with self.assertRaises(ValidationError):
            make().ping(set(range(PING_IDS_MAX + 1)))

    def test_offline_count_excludes_deleted_device_pks(self):
        att = make(latest={"1": {"up": True}, "999": {"up": False}}).dashboard(show_internals=False)["attention"]
        self.assertEqual((att["offline_count"], att["offline"]), (0, []))


if __name__ == "__main__":
    unittest.main()
