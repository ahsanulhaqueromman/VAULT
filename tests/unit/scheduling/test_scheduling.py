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

    def test_switching_modes_preserves_saved_values_for_empty_hidden_fields(self):
        current = values(sched_every="90", sched_days="5,20")
        for mode in ("daily", "semimonthly"):
            with self.subTest(mode=mode):
                data = {"sched_mode": mode, "sched_every": "", "sched_at": "07:45"}
                if mode == "daily":
                    data["sched_days"] = ""
                out = rules.clean_settings(data, current, max_workers=50)
                self.assertEqual((out["sched_every"], out["sched_days"], out["sched_at"]), ("90", "5,20", "07:45"))

    def test_empty_visible_schedule_fields_still_fail(self):
        for mode, field in (("interval", "sched_every"), ("days", "sched_every"), ("semimonthly", "sched_days")):
            with self.subTest(mode=mode), self.assertRaises(ValidationError):
                self.clean(sched_mode=mode, **{field: ""})

    def test_switching_from_days_to_daily_or_semimonthly_allows_1_to_4(self):
        for mode in ("daily", "semimonthly"):
            out = self.clean(sched_mode=mode, sched_every="2")
            self.assertEqual(out["sched_mode"], mode)
            self.assertEqual(out["sched_every"], "2")
        with self.assertRaises(ValidationError):
            self.clean(sched_mode="interval", sched_every="4")


class WhenTests(unittest.TestCase):
    def test_a_day_the_month_lacks_runs_on_its_last_day(self):
        v = values(sched_on="1", sched_mode="semimonthly", sched_days="31", sched_at="02:00")
        tz = timezone(timedelta(hours=6))
        self.assertTrue(rules.is_due(v, datetime(2026, 2, 28, 2, 5, tzinfo=tz)))
        self.assertTrue(rules.is_due(v, datetime(2026, 4, 30, 2, 5, tzinfo=tz)))
        self.assertFalse(rules.is_due(v, datetime(2026, 4, 29, 2, 5, tzinfo=tz)))
        self.assertEqual(rules.next_run(v, datetime(2026, 2, 10, 9, 0, tzinfo=tz)), "2026-02-28 02:00")
        self.assertEqual(rules.days_in_month([30, 31], 2026, 2), [28])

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

    def test_catch_up_early_today_does_not_skip_todays_regular_run(self):
        v = values(sched_on="1", sched_mode="daily", sched_at="23:00", sched_catchup="1")
        catchup_at = NOW.replace(hour=1, minute=0)
        self.assertTrue(rules.is_due(v, catchup_at))
        after_catchup = {**v, "sched_last": str(catchup_at.timestamp())}
        self.assertFalse(rules.is_due(after_catchup, NOW.replace(hour=2, minute=0)))
        self.assertEqual(rules.next_run(after_catchup, NOW.replace(hour=2, minute=0)), "2026-11-15 23:00")
        self.assertTrue(rules.is_due(after_catchup, NOW.replace(hour=23, minute=0)))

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

    def test_catchup_off_limits_same_day_missed_run_and_next_run_matches_due(self):
        v = values(sched_on="1", sched_mode="daily", sched_at="02:00", sched_catchup="0")
        self.assertTrue(rules.is_due(v, NOW.replace(hour=2, minute=10)))
        late = NOW.replace(hour=15, minute=0)
        self.assertFalse(rules.is_due(v, late))
        self.assertEqual(rules.next_run(v, late), "2026-11-16 02:00")
        semi = values(sched_on="1", sched_mode="semimonthly", sched_days="1,15", sched_at="02:00", sched_catchup="1")
        self.assertTrue(rules.is_due(semi, late))
        self.assertEqual(rules.next_run(semi, late), "2026-11-15 15:00")

    def test_retention(self):
        self.assertIsNone(rules.retention_cutoff(rules.retention_months("0"), NOW))
        self.assertEqual(rules.retention_cutoff(rules.retention_months("12"), NOW), NOW - timedelta(days=365))
        self.assertEqual(rules.retention_months("x"), 0)


class RetryTests(unittest.TestCase):
    def apply(self, pending, info, results, intended=(), cancelled=False, now=1000.0, interrupted=False):
        return rules.apply_job_results(pending, info, results, intended, cancelled, now, 60, 7,
                                       interrupted=interrupted)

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

    def test_shutdown_retries_cancelled_and_unreached_without_retrying_completed(self):
        results = [{"device_id": 1, "status": "SUCCESS"},
                   {"device_id": 2, "status": "UNCHANGED"},
                   {"device_id": 3, "status": "CANCELLED"},
                   {"device_id": 5, "status": "FAILED", "failure": "permanent"}]
        pending, info = self.apply({1, 2}, {}, results, intended=[1, 2, 3, 4, 5], interrupted=True)
        self.assertEqual(pending, {3, 4})
        self.assertEqual(info["3"]["next"], 1000.0)
        self.assertIn("service shutdown", info["3"]["msg"])
        # An operator stopping the same job wins over an interruption request.
        self.assertEqual(self.apply(set(), {}, results, intended=[1, 2, 3, 4, 5],
                                    cancelled=True, interrupted=True)[0], set())
        # A later success must not leave a pending interruption.
        self.assertEqual(self.apply(set(), {}, results + [{"device_id": 3, "status": "SUCCESS"}],
                                    intended=[1, 2, 3, 4, 5], interrupted=True)[0], {4})

    def test_interrupted_retry_preserves_auth_backoff_attempt_count(self):
        old = {"kind": "auth", "n": 1, "since": 500.0, "next": 1300.0, "msg": "login", "offline_since": 600.0}
        pending, info = self.apply({3}, {"3": old}, [{"device_id": 3, "status": "CANCELLED"}],
                                   intended=[3], interrupted=True)
        self.assertEqual(pending, {3})
        self.assertEqual((info["3"]["kind"], info["3"]["n"], info["3"]["since"]), ("auth", 1, 500.0))
        self.assertEqual((info["3"]["next"], info["3"]["offline_since"]), (1300.0, 600.0))

    def test_permanent_failure_needs_a_person(self):
        self.assertEqual(self.apply({6}, {}, [{"device_id": 6, "status": "FAILED", "failure": "permanent"}])[0], set())

    def test_prune_expired_offline_drops_stale_offline_only(self):
        now = 1000.0 + 8 * 86400
        info = {
            "1": {"kind": "offline", "n": 0, "since": 1000.0, "next": now, "msg": "down"},
            "2": {"kind": "offline", "n": 0, "since": now - 86400, "next": now, "msg": "down"},
            "3": {"kind": "transient", "n": 1, "since": 1000.0, "next": now, "msg": "timeout"},
        }
        kept, new_info, dropped = rules.prune_expired_offline({1, 2, 3}, info, now, 7)
        self.assertEqual(kept, {2, 3})
        self.assertEqual(dropped, {1})
        self.assertNotIn("1", new_info)
        self.assertIn("2", new_info)
        self.assertIn("3", new_info)


class ChangeBackupTests(unittest.TestCase):
    """Backup on configuration change: which changed devices are due (times in Unix seconds)."""
    T = 1_000_000.0

    def due(self, changes, good=None, tried=None, since=0.0):
        return rules.change_backups_due(changes, good or {}, tried or {}, self.T, since)

    def test_two_minutes_after_a_save(self):
        due = lambda changes, saved: rules.change_backups_due(changes, {}, {}, self.T, 0.0, saved)
        changed = self.T - 300
        self.assertEqual(due({"a": [changed]}, {}), [])                          # 5 min, not saved: still waiting
        self.assertEqual(due({"a": [changed]}, {"a": changed - 60}), [])         # saved before the change
        self.assertEqual(due({"a": [changed]}, {"a": self.T - 60}), [])          # saved a minute ago
        self.assertEqual(due({"a": [changed]}, {"a": self.T - rules.CHANGE_SAVED_QUIET_S}), ["a"])

    def test_ten_minutes_after_the_last_change_without_a_save(self):
        self.assertEqual(self.due({"a": self.T - 540}), [])                      # 9 minutes: still waiting
        self.assertEqual(rules.CHANGE_QUIET_S, 600)
        self.assertEqual(self.due({"a": self.T - rules.CHANGE_QUIET_S}), ["a"])

    def test_never_later_than_twenty_minutes_after_the_first_change(self):
        self.assertEqual(rules.CHANGE_DEADLINE_S, 1200)
        busy = [self.T - 1140 + 60 * i for i in range(19)]                      # a change every minute since 19 min
        self.assertEqual(self.due({"a": busy}), [])
        busy = [self.T - 1200 + 60 * i for i in range(20)]                      # 20 minutes, still typing
        self.assertEqual(self.due({"a": busy}), ["a"])
        # changes already in the last good backup do not count towards the 20 minutes
        self.assertEqual(self.due({"a": busy}, good={"a": self.T - 900}), [])

    def test_a_good_backup_does_not_hold_back_the_next_change(self):
        # backed up 25 minutes ago, changed again 10 minutes ago: due now, without the 30-minute wait of a failed try
        self.assertEqual(self.due({"a": [self.T - 600]}, good={"a": self.T - 1500}, tried={"a": self.T - 1560}),
                         ["a"])

    def test_only_when_the_change_is_newer_than_the_last_good_backup(self):
        changes = {"a": self.T - 900, "b": self.T - 900}
        good = {"a": self.T - 600, "b": self.T - 3600}                            # a was backed up after its change
        self.assertEqual(self.due(changes, good), ["b"])

    def test_only_changes_after_the_switch_was_turned_on_and_within_a_day(self):
        changes = {"old": self.T - 2 * 86400, "before": self.T - 7200, "after": self.T - 1800}
        self.assertEqual(self.due(changes, since=self.T - 3600), ["after"])
        self.assertEqual(self.due(changes), ["before", "after"])                 # oldest change first

    def test_a_failed_device_waits_before_the_next_try(self):
        changes = {"a": self.T - 3600}
        self.assertEqual(self.due(changes, tried={"a": self.T - 600}), [])
        self.assertEqual(self.due(changes, tried={"a": self.T - rules.CHANGE_RETRY_S}), ["a"])
        self.assertEqual(rules.prune_tried({"a": self.T - 600, "b": self.T - 99999}, self.T), {"a": self.T - 600})

    def test_the_plan_says_when_and_why(self):
        plan = lambda times, **kw: rules.change_backup_plan(times, kw.get("good"), kw.get("tried"), kw.get("save"),
                                                            self.T, 0.0)
        p = plan([self.T - 300])                                                  # changed 5 min ago, not saved
        self.assertEqual((p["due"], p["why"]), (self.T + 300, "quiet"))
        p = plan([self.T - 300], save=self.T - 60)                               # saved a minute ago
        self.assertEqual((p["due"], p["why"]), (self.T + 60, "saved"))
        p = plan([self.T - 1140 + 60 * i for i in range(19)])                    # still typing for 19 minutes
        self.assertEqual((p["due"], p["why"]), (self.T + 60, "deadline"))
        p = plan([self.T - 3600], tried=self.T - 600)                            # its last try failed
        self.assertEqual((p["due"], p["why"]), (self.T + 1200, "retry"))
        self.assertIsNone(plan([self.T - 900], good=self.T - 600))              # already in a good backup

    def test_the_switch_is_stored_and_kept_when_missing(self):
        clean = lambda **d: rules.clean_settings({"workers": 5, **d}, values(change_backup="1"), max_workers=50)
        self.assertEqual((clean(change_backup="0")["change_backup"], clean()["change_backup"]), ("0", "1"))

    def test_hardware_alarms_are_on_unless_turned_off(self):
        self.assertEqual(rules.DEFAULTS["hardware_alarms"], "1")
        clean = lambda stored, **d: rules.clean_settings({"workers": 5, **d}, values(**stored), max_workers=50)
        self.assertEqual(clean({})["hardware_alarms"], "1")
        self.assertEqual(clean({}, hardware_alarms="0")["hardware_alarms"], "0")
        self.assertEqual(clean({"hardware_alarms": "0"})["hardware_alarms"], "0")      # kept when not sent

    def test_changes_to_review_are_on_unless_turned_off(self):
        clean = lambda stored, **d: rules.clean_settings({"workers": 5, **d}, values(**stored), max_workers=50)
        self.assertEqual((rules.DEFAULTS["change_alert"], clean({})["change_alert"],
                          clean({}, change_alert="0")["change_alert"], clean({"change_alert": "0"})["change_alert"]),
                         ("1", "1", "0", "0"))

    def test_login_without_radius_alarm_is_on_unless_turned_off(self):
        self.assertEqual(rules.DEFAULTS["break_glass"], "1")
        clean = lambda stored, **d: rules.clean_settings({"workers": 5, **d}, values(**stored), max_workers=50)
        self.assertEqual((clean({})["break_glass"], clean({}, break_glass=False)["break_glass"],
                          clean({"break_glass": "0"})["break_glass"]), ("1", "0", "0"))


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

    def test_turning_backup_on_change_on_counts_changes_from_now(self):
        uc = self.make()
        uc.save_settings({"workers": 5, "change_backup": "1"})
        self.assertEqual((self.store.rows["change_backup"], self.store.rows["change_backup_since"]),
                         ("1", str(NOW.timestamp())))
        self.store.rows["change_backup_since"] = "5"
        uc.save_settings({"workers": 5, "change_backup": "1"})                  # already on: keeps its start
        self.assertEqual(self.store.rows["change_backup_since"], "5")

    def test_bad_form_stores_nothing(self):
        uc = self.make()
        with self.assertRaises(ValidationError):
            uc.save_settings({"workers": 999})
        self.assertEqual(self.store.rows, {})

    def test_device_down_alert_and_sound_defaults_and_toggle(self):
        uc = self.make()
        self.assertEqual((uc.current()["device_down_alert"], uc.current()["device_down_sound"]), ("1", "1"))
        saved = uc.save_settings({"workers": 5, "device_down_alert": "0", "device_down_sound": "0"})
        self.assertEqual((saved["device_down_alert"], saved["device_down_sound"]), ("0", "0"))
        saved2 = uc.save_settings({"workers": 5, "device_down_alert": True, "device_down_sound": True})
        self.assertEqual((saved2["device_down_alert"], saved2["device_down_sound"]), ("1", "1"))

    def test_corrupt_schedule_fields_and_non_digit_results_do_not_crash(self):
        v = values(sched_on="1", sched_mode="daily", sched_at="bad", sched_every="abc", sched_catchup="0")
        self.assertFalse(rules.is_due(v, NOW))
        self.assertEqual(rules.next_run(v, NOW), "2026-11-15 02:00")
        v_interval = values(sched_on="1", sched_mode="interval", sched_every="xyz",
                            sched_last=str(NOW.timestamp() - 60))
        self.assertFalse(rules.is_due(v_interval, NOW))
        self.assertEqual(rules.next_run(v_interval, NOW), "2026-11-15 02:29")
        v_bad_last = values(sched_on="1", sched_mode="interval", sched_every="xyz", sched_last="bad")
        self.assertTrue(rules.is_due(v_bad_last, NOW))
        pending, info = rules.apply_job_results(
            pending={1},
            info={"1": {"kind": "offline", "n": 0, "since": 100.0, "next": 150.0, "msg": "down"},
                  "bad": {"kind": "offline"}},
            results=[{"device_id": "bad", "status": "FAILED", "failure": "offline"}],
            intended=[1, "bad"],
            cancelled=False,
            now=200.0,
            reconnect_seconds=60,
            max_days=7,
        )
        self.assertEqual(pending, {1})
        self.assertEqual(list(info.keys()), ["1"])


if __name__ == "__main__":
    unittest.main()
