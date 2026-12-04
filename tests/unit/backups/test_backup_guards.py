"""Login guard, smaller-configuration guard and the one alert per job (pure domain rules)."""
import threading
import time
import unittest

from domain.backups.config_guard import SHRINK_MIN_CHARS, shrink_problem
from domain.backups.job_alert import MAX_LINES, job_alert
from domain.backups.login_guard import LoginBlocked, LoginGuard


class Rejected(Exception):
    pass


def rejected(exc):
    return isinstance(exc, Rejected)


def attempt(guard, user, outcome):
    """One login: outcome "ok", "reject" or "timeout". Returns what happened."""
    try:
        with guard.login(user, rejected):
            if outcome == "reject":
                raise Rejected()
            if outcome == "timeout":
                raise TimeoutError()
        return "ok"
    except LoginBlocked:
        return "blocked"
    except Rejected:
        return "rejected"
    except TimeoutError:
        return "timeout"


class LoginGuardTests(unittest.TestCase):
    def test_wrong_password_stops_after_the_limit(self):
        guard = LoginGuard(limit=3)
        outcomes = [attempt(guard, "noc", "reject") for _ in range(10)]
        self.assertEqual(outcomes, ["rejected"] * 3 + ["blocked"] * 7)
        self.assertTrue(guard.blocked("NOC "))          # same user, any case / spacing

    def test_a_user_that_logged_in_is_never_blocked(self):
        guard = LoginGuard(limit=2)
        self.assertEqual(attempt(guard, "noc", "ok"), "ok")
        outcomes = [attempt(guard, "noc", "reject") for _ in range(5)]
        self.assertEqual(outcomes, ["rejected"] * 5)    # device-specific passwords: other devices still tried
        self.assertFalse(guard.blocked("noc"))

    def test_timeouts_do_not_count_and_users_are_separate(self):
        guard = LoginGuard(limit=1)
        self.assertEqual(attempt(guard, "noc", "timeout"), "timeout")
        self.assertEqual(attempt(guard, "noc", "reject"), "rejected")
        self.assertEqual(attempt(guard, "noc", "reject"), "blocked")
        self.assertEqual(attempt(guard, "admin", "ok"), "ok")

    def test_parallel_workers_never_exceed_the_limit(self):
        guard, rejections, lock = LoginGuard(limit=3), [0], threading.Lock()

        def worker():
            try:
                with guard.login("noc", rejected):
                    time.sleep(0.01)
                    with lock:
                        rejections[0] += 1
                    raise Rejected()
            except (Rejected, LoginBlocked):
                pass

        threads = [threading.Thread(target=worker) for _ in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(rejections[0], 3)

    def test_parallel_after_the_first_success(self):
        guard, inside, peak, lock = LoginGuard(limit=3), [0], [0], threading.Lock()
        attempt(guard, "noc", "ok")

        def worker():
            with guard.login("noc", rejected):
                with lock:
                    inside[0] += 1
                    peak[0] = max(peak[0], inside[0])
                time.sleep(0.05)
                with lock:
                    inside[0] -= 1

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertGreater(peak[0], 1)


class ShrinkGuardTests(unittest.TestCase):
    big = "\n".join(f"interface Gi0/{i}\n description link {i}" for i in range(200))

    def test_much_smaller_is_refused(self):
        problem = shrink_problem(self.big, "hostname R1\nend", 50)
        self.assertIn("much smaller", problem)
        self.assertIn("-> 2 lines", problem)

    def test_normal_change_small_previous_and_off(self):
        self.assertEqual(shrink_problem(self.big, self.big[: len(self.big) * 6 // 10], 50), "")
        self.assertEqual(shrink_problem("x" * (SHRINK_MIN_CHARS - 1), "", 50), "")
        self.assertEqual(shrink_problem(self.big, "", 0), "")


def row(dev, status, failure=None, message="m"):
    return {"device_id": dev, "ip": f"10.0.0.{dev}", "name": f"R{dev}", "status": status, "failure": failure,
            "message": message}


class JobAlertTests(unittest.TestCase):
    def alert(self, results, reason="scheduled", offline_before=(), still_waiting=()):
        return job_alert("ab12", reason, results, offline_before, still_waiting, 7, "2026-12-04 02:30")

    def test_nothing_to_say(self):
        self.assertIsNone(self.alert([row(1, "SUCCESS"), row(2, "UNCHANGED"), row(3, "CANCELLED")]))
        # a temporary failure alerts only when the automatic retry failed too
        self.assertIsNone(self.alert([row(1, "FAILED", "transient")]))
        # already offline before this job and still waited for: no repeat every night
        self.assertIsNone(self.alert([row(1, "FAILED", "offline")], offline_before={1}, still_waiting={1}))

    def test_one_message_for_every_kind(self):
        alert = self.alert([row(1, "FAILED", "permanent", "Login not attempted"), row(2, "FAILED", "offline"),
                            row(3, "FAILED", "offline"), row(4, "SUCCESS")],
                           offline_before={3}, still_waiting={2})
        self.assertIn("3 devices need attention", alert["title"])
        body = alert["body"]
        self.assertIn("1 saved or unchanged, 3 failed", body)
        self.assertIn("R1 (10.0.0.1): Login not attempted", body)
        self.assertIn("Offline", body)
        self.assertIn("R2 (10.0.0.2)", body)
        self.assertIn("more than 7 days", body)             # R3 given up
        self.assertIn("R3 (10.0.0.3)", body)

    def test_retry_failure_and_large_jobs(self):
        alert = self.alert([row(1, "FAILED", "transient")], reason="retry-after-reconnect")
        self.assertIn("automatic retry", alert["body"])
        many = self.alert([row(i, "FAILED", "auth", "x" * 300) for i in range(1, 501)])
        self.assertIn("500 devices", many["title"])
        self.assertLessEqual(len(many["body"]), 3800)
        self.assertLessEqual(many["body"].count("\n- "), MAX_LINES)


if __name__ == "__main__":
    unittest.main()
