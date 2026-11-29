"""Session Log: events -> sessions (domain/commandlog/sessions.py), without a database."""
import unittest
from datetime import datetime, timedelta, timezone

from domain.commandlog.sessions import assemble, build, split_by_source

T0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)


def at(seconds):
    return T0 + timedelta(seconds=seconds)


def ev(seconds, kind, command="", source="", user="ahsan", **extra):
    return {"id": 1, "ts": at(seconds), "username": user, "device_ip": "103.88.140.188", "kind": kind,
            "command": command, "source_ip": source, "result": "", **extra}


def radius_login(seconds, source="10.10.10.7"):
    return ev(seconds, "login", source=source, id=0, radius=True)


def radius_stop(seconds, started):
    return ev(seconds, "logout", id=0, radius=True, started=None if started is None else at(started))


def shape(sessions):
    """(closed, end in seconds or None) per session, oldest first."""
    return [(s["closed"], s["end"] and int((s["end"] - T0).total_seconds())) for s in sessions]


class RadiusStopTests(unittest.TestCase):
    def test_refresh_does_not_log_the_user_out(self):
        # WebFig refresh: a second login, then the Stop of the first accounting session
        self.assertEqual(shape(build([radius_login(0), radius_login(20), radius_stop(21, 0)])), [(False, None)])

    def test_logout_after_a_refresh_closes(self):
        items = [radius_login(0), radius_login(20), radius_stop(21, 0), radius_stop(300, 20)]
        self.assertEqual(shape(build(items)), [(True, 300)])

    def test_plain_logout_and_unknown_start(self):
        self.assertEqual(shape(build([radius_login(0), radius_stop(300, 0)])), [(True, 300)])
        self.assertEqual(shape(build([radius_login(0), radius_stop(300, None)])), [(True, 300)])

    def test_stop_of_the_previous_login_closes_that_session_only(self):
        items = [radius_login(0), ev(5, "command", "show run"), radius_login(60), radius_stop(61, 0)]
        self.assertEqual(shape(build(items)), [(True, 61), (False, None)])

    def test_stop_of_a_login_before_the_period_leaves_the_open_session(self):
        self.assertEqual(shape(build([radius_login(0), radius_stop(300, -5000)])), [(False, None)])


class BuildTests(unittest.TestCase):
    def test_syslog_and_radius_login_are_one_session(self):
        items = [radius_login(0), ev(2, "login", source="10.10.10.7"), ev(10, "change", "/ip address add"),
                 ev(30, "logout", source="10.10.10.7")]
        sessions = build(items)
        self.assertEqual(len(sessions), 1)
        self.assertEqual((sessions[0]["changes"], sessions[0]["source_ip"], sessions[0]["closed"]),
                         (1, "10.10.10.7", True))

    def test_long_silence_starts_a_new_session(self):
        sessions = build([ev(0, "command", "show run"), ev(3600, "command", "show ver")])
        self.assertEqual(len(sessions), 2)
        self.assertFalse(sessions[0]["login_seen"])

    def test_failed_logins_are_not_sessions(self):
        self.assertEqual(build([ev(0, "login-failed")]), [])


class SplitBySourceTests(unittest.TestCase):
    def test_two_people_on_one_account_get_a_session_each(self):
        items = [ev(0, "login", source="10.0.0.1"), ev(5, "login", source="10.0.0.2"),
                 ev(10, "command", "show run", source="10.0.0.1")]
        streams = split_by_source(items)
        self.assertEqual(sorted(len(s) for s in streams), [1, 2])


class AssembleTests(unittest.TestCase):
    def test_status_totals_search_and_risky_commands(self):
        events = [radius_login(0), ev(10, "command", "reload"), ev(20, "command", "show clock"),
                  radius_login(100, source="10.10.10.8"), radius_stop(200, 100)]
        events[3]["username"] = "rahim"
        events[4]["username"] = "rahim"
        out, totals = assemble(events, since=at(-60), now=at(60), name_of=lambda ip: "edge-mt")
        self.assertEqual([s["status"] for s in out], ["active", "closed"])
        self.assertEqual((totals["sessions"], totals["users"], totals["active"], totals["risky"]), (2, 2, 1, 1))
        self.assertEqual(out[0]["device"], "edge-mt")
        self.assertNotIn("logins", out[0])                      # internal fields do not leave the domain
        only, _ = assemble(events, since=at(-60), now=at(60), q="rahim")
        self.assertEqual([s["username"] for s in only], ["rahim"])

    def test_sessions_over_before_the_period_are_left_out(self):
        out, totals = assemble([radius_login(0), radius_stop(60, 0)], since=at(3600), now=at(4000))
        self.assertEqual((out, totals["sessions"]), ([], 0))


if __name__ == "__main__":
    unittest.main()
