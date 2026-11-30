"""Scheduling: the rules (form, due, next run, retention, retries) and the Settings use cases, without a database."""
import unittest
from datetime import datetime, timedelta, timezone

from application.scheduling.use_cases import SchedulingUseCases
from domain.scheduling import rules
from domain.shared.errors import ValidationError

BD = timezone(timedelta(hours=6))
NOW = datetime(2026, 11, 15, 1, 30, tzinfo=BD)          # the 15th, before the 02:00 run


def values(**kw):
    return {**{k: (v if v is not None else "10") for k, v in rules.DEFAULTS.items()}, **kw}


class MemoryStore:
    def __init__(self, **stored):
        self.rows = dict(stored)

    def get(self, key):
        return self.rows.get(key, "")

    def many(self, keys):
        return {k: self.rows[k] for k in keys if k in self.rows}

    def put(self, new):
        self.rows.update(new)


class Jobs:
    running = False

    def job_running(self):
        return self.running


class FormTests(unittest.TestCase):
    def clean(self, **data):
        return rules.clean_settings(data, values(), max_workers=50)

    def test_valid_form_is_stored_as_text(self):
        out = self.clean(workers=8, sched_on=True, sched_mode="daily", sched_every=60, sched_at="03:15",
                         sched_days="15, 1,1", log_retention_months="12")
        self.assertEqual((out["workers"], out["sched_on"], out["sched_days"], out["sched_at"]), ("8", "1", "1,15", "03:15"))

    def test_bad_values_are_refused(self):
        for bad in ({"workers": 0}, {"workers": 51}, {"sched_every": 4}, {"sched_mode": "days", "sched_every": 0},
                    {"sched_at": "24:00"}, {"sched_days": "0"}, {"sched_days": "a"}, {"log_retention_months": "6"}):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                self.clean(**bad)

    def test_unknown_mode_falls_back_to_interval(self):
        self.assertEqual(self.clean(sched_mode="hourly")["sched_mode"], "interval")


class WhenTests(unittest.TestCase):
    def test_semimonthly_due_after_the_time_once(self):
        v = values(sched_on="1", sched_mode="semimonthly", sched_days="1,15", sched_at="02:00")
        self.assertFalse(rules.is_due(v, NOW))
        later = NOW.replace(hour=2, minute=5)
        self.assertTrue(rules.is_due(v, later))
        self.assertFalse(rules.is_due({**v, "sched_last": str(later.timestamp())}, later + timedelta(hours=1)))

    def test_catch_up_runs_a_missed_day_within_24_hours(self):
        v = values(sched_on="1", sched_mode="semimonthly", sched_days="14", sched_at="02:00", sched_catchup="1")
        self.assertTrue(rules.is_due(v, NOW))
        self.assertFalse(rules.is_due({**v, "sched_catchup": "0"}, NOW))

    def test_interval(self):
        v = values(sched_on="1", sched_mode="interval", sched_every="60", sched_last=str(NOW.timestamp() - 1800))
        self.assertFalse(rules.is_due(v, NOW))
        self.assertTrue(rules.is_due(v, NOW + timedelta(minutes=31)))

    def test_next_run(self):
        v = values(sched_on="1", sched_mode="semimonthly", sched_days="1,15", sched_at="02:00")
        self.assertEqual(rules.next_run(v, NOW), "2026-11-15 02:00")
        ran = {**v, "sched_last": str(NOW.replace(hour=2).timestamp())}
        self.assertEqual(rules.next_run(ran, NOW.replace(hour=3)), "2026-12-01 02:00")
        self.assertEqual(rules.next_run(values(sched_on="0"), NOW), "")

    def test_retention(self):
        self.assertIsNone(rules.retention_cutoff(rules.retention_months("0"), NOW))
        self.assertEqual(rules.retention_cutoff(rules.retention_months("12"), NOW), NOW - timedelta(days=365))
        self.assertEqual(rules.retention_months("x"), 0)


class RetryTests(unittest.TestCase):
    def apply(self, pending, info, results, intended=(), cancelled=False, now=1000.0):
        return rules.apply_job_results(pending, info, results, intended, cancelled, now, 60, 7)

    def test_success_leaves_and_transient_backs_off_then_gives_up(self):
        pending, info = self.apply({1}, {}, [{"device_id": 1, "status": "SUCCESS"},
                                             {"device_id": 2, "status": "FAILED", "failure": "transient"}])
        self.assertEqual(pending, {2})
        self.assertEqual((info["2"]["n"], info["2"]["next"]), (1, 1600.0))
        for _ in range(2):
            pending, info = self.apply(pending, info, [{"device_id": 2, "status": "FAILED", "failure": "transient"}])
        self.assertEqual(info["2"]["n"], 3)
        pending, info = self.apply(pending, info, [{"device_id": 2, "status": "FAILED", "failure": "transient"}])
        self.assertEqual((pending, info), (set(), {}))

    def test_offline_waits_then_expires(self):
        pending, info = self.apply(set(), {}, [{"device_id": 3, "status": "FAILED", "offline": True}])
        self.assertEqual((pending, info["3"]["next"]), ({3}, 1060.0))
        pending, info = self.apply(pending, info, [{"device_id": 3, "status": "FAILED", "offline": True}],
                                   now=1000.0 + 8 * 86400)
        self.assertEqual(pending, set())

    def test_unreached_devices_wait_unless_cancelled(self):
        self.assertEqual(self.apply(set(), {}, [], intended=[4, 5])[0], {4, 5})
        self.assertEqual(self.apply(set(), {}, [], intended=[4, 5], cancelled=True)[0], set())

    def test_permanent_failure_needs_a_person(self):
        self.assertEqual(self.apply({6}, {}, [{"device_id": 6, "status": "FAILED", "failure": "permanent"}])[0], set())


class UseCaseTests(unittest.TestCase):
    def make(self, **stored):
        self.store, self.jobs = MemoryStore(**stored), Jobs()
        return SchedulingUseCases(self.store, self.jobs, clock=lambda: NOW, max_workers=50, default_workers=10)

    def test_page_shows_defaults_next_run_and_job(self):
        uc = self.make(sched_on="1")
        self.jobs.running = True
        page = uc.settings_page()
        self.assertEqual((page["workers"], page["next_run"], page["running"], page["last_run"]),
                         ("10", "2026-11-15 02:00", True, 0.0))

    def test_turning_an_interval_schedule_on_starts_counting_now(self):
        uc = self.make()
        uc.save_settings({"workers": 5, "sched_on": "1", "sched_mode": "interval", "sched_every": 60})
        self.assertEqual(self.store.rows["sched_last"], str(NOW.timestamp()))
        self.assertEqual(self.store.rows["workers"], "5")

    def test_semimonthly_keeps_its_last_run(self):
        uc = self.make()
        uc.save_settings({"workers": 5, "sched_on": "1", "sched_mode": "semimonthly"})
        self.assertNotIn("sched_last", self.store.rows)

    def test_bad_form_stores_nothing(self):
        uc = self.make()
        with self.assertRaises(ValidationError):
            uc.save_settings({"workers": 999})
        self.assertEqual(self.store.rows, {})


if __name__ == "__main__":
    unittest.main()
