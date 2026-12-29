"""Session Log: the rules in domain/commandlog/rules.py and the use cases, with in-memory ports (no database)."""
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone

from application.commandlog.use_cases import SessionLogUseCases
from domain.commandlog import rules
from domain.shared.errors import Unavailable

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def ev(minutes_ago, kind, user="alice", ip="10.0.0.1", command="", source="192.0.2.7", id_=1):
    return {"id": id_, "ts": NOW - timedelta(minutes=minutes_ago), "username": user, "device_ip": ip, "kind": kind,
            "command": command, "result": "", "source_ip": source}


class MemoryStore:
    def __init__(self, events=(), state=None, sources=(), lines=()):
        self.events, self.state, self.sources, self.lines = list(events), state, list(sources), list(lines)
        self.dismissed = []

    def history(self, since, until, q, kind, limit, name_of):
        rows = [e for e in reversed(self.events) if (not kind or e["kind"] == kind)]
        return {"totals": {"total": len(self.events)}, "events": rows[:limit], "top_changers": [],
                "seen": (q, kind)}

    def session_events(self, since, until, user, device, limit):
        names = set(user) if isinstance(user, tuple) else {user.casefold()} if user else set()
        rows = [dict(e) for e in self.events if e["ts"] >= since and (until is None or e["ts"] < until)
                and (not names or e["username"].casefold() in names) and (not device or e["device_ip"] == device)]
        return (rows, False) if limit is None else (rows[-limit:], len(rows) > limit)

    def session_usernames(self, since, until, device):
        return Counter(e["username"].casefold() for e in self.events if since <= e["ts"] < until
                       and (not device or e["device_ip"] == device) and e["kind"] != "login-failed")

    def syslog_devices(self):
        return {e["device_ip"] for e in self.events}

    def hostnames(self):
        return {"10.0.0.1": "core-sw"}

    def receiver_state(self):
        return self.state

    def syslog_sources(self, limit):
        return self.sources[:limit]

    def dismiss_note(self, note):
        self.dismissed.append(note)
        return note in ("rejected", "dropped")

    def login_lines(self, devices, usernames, since, until):
        return self.lines

    save_known = None

    def save_reporters(self, since):
        return self.save_known

    alarms = ()

    def open_alarms(self, limit):
        return [dict(a) for a in self.alarms[:limit]], len(self.alarms)

    def dismiss_alarm(self, alarm_id, username):
        return {"device_ip": "10.0.0.1", "kind": "power", "part": "PWR1"} if alarm_id == 1 else None

    sound = True

    def alarm_sound_on(self):
        return self.sound

    def silence_alarm(self, alarm_id, username):
        for a in self.alarms:
            if a["id"] == alarm_id and not a.get("silenced"):
                a.update(silenced=True, silenced_by=username)
                return {"device_ip": a["device_ip"], "kind": a["kind"], "part": a["part"]}
        return None

    def silence_all_alarms(self, username, kinds):
        ringing = [a for a in self.alarms if a["kind"] in kinds and not a.get("silenced")]
        for a in ringing:
            a.update(silenced=True, silenced_by=username)
        return len(ringing)


class MemoryRadius:
    def __init__(self, nas=(("10.0.0.1", "huawei"), ("10.0.0.2", "cisco")), logins=(), stops=(), down=False,
                 open_rows=()):
        self.nas, self.logins, self.stops, self.down = list(nas), list(logins), list(stops), down
        self.open_rows = list(open_rows)

    def _check(self):
        if self.down:
            raise Unavailable("RADIUS down")

    def nas_addresses(self):
        self._check()
        return self.nas

    def accepted_logins(self, since, nas_ips, username, until, **kwargs):
        self._check()
        return [r for r in self.logins if r[1] in nas_ips and self._matches(r, username)
                and r[2] >= since and (until is None or r[2] < until)]

    def accounting_stops(self, since, nas_ips, username, until, usernames, **kwargs):
        self._check()
        return [r for r in self.stops if self._matches(r, username) and r[3] >= since
                and (until is None or r[3] < until)]

    def accounting_stop_devices(self, since, until, nas_ips):
        self._check()
        return [r[1] for r in self.stops if r[1] in nas_ips and since <= r[3] < until]

    def accounting_open(self, since, nas_ips, username, usernames, **kwargs):
        self._check()
        return [r for r in self.open_rows if self._matches(r, username) and r[3] >= since]

    @staticmethod
    def _matches(row, username):
        return not username or row[0].casefold() in (username if isinstance(username, tuple) else (username.casefold(),))

    def report_usernames(self, since, until, nas_ips, *, open_since=None):
        self._check()
        users = Counter(r[0].casefold() for r in self.logins if r[1] in nas_ips and since <= r[2] < until)
        users.update(r[0].casefold() for r in self.stops if r[1] in nas_ips and since <= r[3] < until)
        if open_since is not None:
            users.update(r[0].casefold() for r in self.open_rows if r[1] in nas_ips and r[2] < until and r[3] >= open_since)
        return users, []

    def namer(self, hostnames):
        return lambda ip: hostnames.get(ip, "")


def make(store=None, radius=None):
    return SessionLogUseCases(store or MemoryStore(), radius or MemoryRadius(), clock=lambda: NOW)


class RuleTests(unittest.TestCase):
    def test_window_and_masked_source(self):
        self.assertEqual((rules.window(168), rules.window(5)), (168, 24))
        self.assertEqual((rules.user_source("***"), rules.user_source("10.1.1.1")), ("", "10.1.1.1"))

    def test_allowed_senders(self):
        exact, nets = rules.parse_allowed([("10.0.0.1", "huawei"), ("10.9.0.0/24", "cisco"), ("0.0.0.0/0", "x"),
                                           ("junk", "x")])
        self.assertEqual(set(exact), {"10.0.0.1"})
        self.assertTrue(rules.is_allowed("10.9.0.20", exact, nets))
        self.assertFalse(rules.is_allowed("8.8.8.8", exact, nets))
        self.assertFalse(rules.is_allowed("not-an-ip", exact, nets))

    def test_receiver_view(self):
        self.assertEqual(rules.receiver_view(None, NOW, lambda ip: False)["seen"], False)
        state = {"heartbeat": NOW - timedelta(seconds=20), "port": 514, "rejected": 3,
                 "rejected_at": NOW - timedelta(hours=1), "rejected_last_ip": "8.8.8.8", "dropped": 0}
        view = rules.receiver_view(state, NOW, lambda ip: False)
        self.assertEqual((view["running"], view["rejected"], view["rejected_last_ip"]), (True, 3, "8.8.8.8"))
        self.assertEqual(rules.receiver_view(state, NOW, lambda ip: True)["rejected"], 0)      # added since
        old = {**state, "heartbeat": NOW - timedelta(minutes=5), "rejected_at": NOW - timedelta(days=2)}
        self.assertEqual((rules.receiver_view(old, NOW, lambda ip: False)["running"],
                          rules.receiver_view(old, NOW, lambda ip: False)["rejected"]), (False, 0))

    def test_login_source_prefers_a_login_line_then_the_closest(self):
        row = {"authdate": NOW}
        cand = [(NOW + timedelta(minutes=1), "10.2.2.2", False), (NOW + timedelta(minutes=5), "10.3.3.3", True),
                (NOW + timedelta(minutes=30), "10.4.4.4", True)]
        self.assertEqual(rules.login_source(row, cand), "10.3.3.3")
        self.assertEqual(rules.login_source(row, cand[:1]), "10.2.2.2")
        self.assertIsNone(rules.login_source(row, cand[2:]))

    def test_a_rejected_login_takes_only_a_refused_login_line(self):
        rejected = {"authdate": NOW, "reply": "Access-Reject"}
        cand = [(NOW + timedelta(seconds=5), "10.2.2.2", "command"),
                (NOW + timedelta(seconds=20), "10.9.9.9", "login-failed")]
        self.assertEqual(rules.login_source(rejected, cand), "10.9.9.9")
        self.assertIsNone(rules.login_source(rejected, cand[:1]))       # another session's command: not its source
        self.assertEqual(rules.login_source({"authdate": NOW, "reply": "Access-Accept"}, cand), "10.2.2.2")


class UseCaseTests(unittest.TestCase):
    def test_history_cleans_the_filter(self):
        out = make(MemoryStore([ev(5, "command", command="show run")])).history(hours=5, q="  x " * 60, kind="bad")
        self.assertEqual(out["hours"], 24)
        self.assertEqual(out["seen"], (("  x " * 60).strip()[:100], ""))      # at most 100 characters, kind ignored

    def test_session_starts_at_the_radius_login_and_ends_at_its_stop(self):
        login_t, stop_t = NOW - timedelta(minutes=30), NOW - timedelta(minutes=5)
        radius = MemoryRadius(logins=[("alice", "10.0.0.1", login_t, "192.0.2.7")],
                              stops=[("alice", "10.0.0.1", login_t, stop_t, "192.0.2.7")])
        out = make(MemoryStore([ev(20, "command", command="display version")]), radius).sessions(hours=24)
        self.assertEqual(len(out["sessions"]), 1)
        s = out["sessions"][0]
        self.assertEqual((s["start"], s["end"], s["commands"], s["source_ip"]), (login_t, stop_t, 1, "192.0.2.7"))

    def test_ongoing_sessions_cross_report_boundary_only_with_fresh_accounting(self):
        ip, source = "10.0.0.1", "192.0.2.7"
        for hours in (25, 72):
            started = NOW - timedelta(hours=hours)
            logins = [("alice", ip, started, source)] if hours == 25 else []
            radius = MemoryRadius(logins=logins, open_rows=[
                ("alice", ip, started, NOW - timedelta(minutes=1), source, 120)])
            log = make(radius=radius)
            session, = log.sessions(hours=24)["sessions"]
            self.assertEqual((session["start"], session["status"]), (started, "active"))
            self.assertFalse(log.sessions(hours=24, until=NOW)["sessions"])
            radius.open_rows = [("alice", ip, started, NOW - timedelta(hours=1), source, 120)]
            self.assertFalse(log.sessions(hours=24)["sessions"])

    def test_active_sessions_are_not_limited_to_200(self):
        store = MemoryStore([ev(1, "login", user=f"operator{i}") for i in range(207)])
        self.assertEqual(len(make(store).active_sessions()), 207)

    def test_accounting_only_closed_session_started_before_lookback(self):
        start, end = NOW - timedelta(days=4), NOW - timedelta(hours=1)
        radius = MemoryRadius(stops=[("alice", "10.0.0.1", start, end, "192.0.2.7")])
        report = make(radius=radius).sessions(hours=24)
        session, = report["sessions"]
        self.assertEqual((session["start"], session["end"], session["status"], session["source_ip"]),
                         (start, end, "closed", "192.0.2.7"))

    def test_fresh_accounting_only_session_in_current_window(self):
        started = NOW - timedelta(minutes=30)
        radius = MemoryRadius(open_rows=[("alice", "10.0.0.1", started, NOW - timedelta(minutes=1),
                                         "192.0.2.7", 120)])
        session, = make(radius=radius).active_sessions()
        self.assertEqual((session["start"], session["status"]), (started, "active"))

    def test_stop_only_device_evidence_is_not_limited_to_current_identity(self):
        started = NOW - timedelta(minutes=30)
        radius = MemoryRadius(stops=[("other", "10.0.0.1", NOW - timedelta(hours=2),
                                     NOW - timedelta(hours=1), "192.0.2.7")],
                              open_rows=[("alice", "10.0.0.1", started, NOW-timedelta(minutes=1), "192.0.2.7")])
        session, = make(radius=radius).active_sessions()
        self.assertEqual((session["username"], session["start"], session["status"]), ("alice", started, "active"))

    def test_more_than_twenty_thousand_events_do_not_evict_live_candidates(self):
        # Older command-heavy accounts are not active candidates; the original raw-event limit
        # must not cut off one recently active account's own session.
        records = [ev(1, "login", user="old-active", id_=1)]
        records.extend(ev(1, "command", user="busy", command="show clock", id_=i+2) for i in range(20100))
        sessions = make(MemoryStore(records)).active_sessions()
        self.assertEqual({s["username"] for s in sessions}, {"old-active", "busy"})
        self.assertEqual(next(s for s in sessions if s["username"] == "busy")["commands"], 20100)

    def test_an_idle_user_stays_active_while_accounting_holds_the_session_open(self):
        login_t = NOW - timedelta(minutes=40)
        earlier = NOW - timedelta(hours=3)
        logins = [("alice", "10.0.0.1", login_t, "192.0.2.7"), ("alice", "10.0.0.1", earlier, "192.0.2.7")]
        stops = [("alice", "10.0.0.1", earlier, earlier + timedelta(minutes=10), "192.0.2.7")]
        store = MemoryStore([ev(35, "command", command="display version")])
        idle = make(store, MemoryRadius(logins=logins, stops=stops)).sessions(hours=24)["sessions"]
        self.assertEqual(idle[0]["status"], "no-logout")              # idle 35 minutes, accounting not read
        held = MemoryRadius(logins=logins, stops=stops,
                            open_rows=[("alice", "10.0.0.1", login_t, NOW - timedelta(minutes=2), "192.0.2.7")])
        self.assertEqual(make(store, held).sessions(hours=24)["sessions"][0]["status"], "active")
        # a device that never sends a Stop and has no Interim-Update interval: its open rows are not trusted
        no_stops = MemoryRadius(logins=logins, open_rows=held.open_rows)
        self.assertEqual(make(store, no_stops).sessions(hours=24)["sessions"][0]["status"], "no-logout")
        # a device that sends RADIUS Interim-Updates (6-tuple with interval > 0) stays Active even with no Stops
        interim_only = MemoryRadius(
            logins=logins,
            open_rows=[("alice", "10.0.0.1", login_t, NOW - timedelta(minutes=2), "192.0.2.7", 300)],
        )
        self.assertEqual(make(store, interim_only).sessions(hours=24)["sessions"][0]["status"], "active")

    def test_saved_badge_only_for_devices_that_report_their_saves(self):
        store = MemoryStore([ev(20, "change", command="hostname R1")])
        store.events[0]["vendor"] = "cisco"
        self.assertFalse(make(store).sessions(hours=24)["sessions"][0]["saved"])
        store.save_known = set()                                       # this Cisco never sent a write memory
        self.assertIsNone(make(store).sessions(hours=24)["sessions"][0]["saved"])

    def test_radius_down_still_gives_sessions_from_syslog(self):
        out = make(MemoryStore([ev(20, "login"), ev(10, "command", command="display version", id_=2)]),
                   MemoryRadius(down=True)).sessions(hours=24)
        self.assertEqual(len(out["sessions"]), 1)
        self.assertEqual(out["sessions"][0]["device"], "core-sw")

    def test_sources_only_lists_devices_still_on_nas_clients(self):
        store = MemoryStore(sources=[{"ip": "10.0.0.1"}, {"ip": "10.0.0.9"}])
        self.assertEqual([s["ip"] for s in make(store).sources()], ["10.0.0.1"])
        self.assertEqual(len(make(store, MemoryRadius(down=True)).sources()), 2)       # cannot tell: show all

    def test_receiver_note_clears_once_the_sender_is_on_nas_clients(self):
        state = {"heartbeat": NOW, "port": 514, "rejected": 2, "rejected_at": NOW, "rejected_last_ip": "10.0.0.2",
                 "dropped": 0}
        self.assertEqual(make(MemoryStore(state=state)).receiver_status()["rejected"], 0)
        self.assertEqual(make(MemoryStore(state={**state, "rejected_last_ip": "8.8.8.8"})).receiver_status()["rejected"], 2)

    def test_fill_login_sources(self):
        rows = [{"username": "bob", "nas_ip": "10.0.0.1", "authdate": NOW, "from_ip": ""},
                {"username": "eve", "nas_ip": "10.0.0.1", "authdate": NOW, "from_ip": "1.1.1.1"}]
        lines = [("bob", "10.0.0.1", NOW + timedelta(seconds=30), "***", True),
                 ("bob", "10.0.0.1", NOW + timedelta(minutes=1), "198.51.100.4", False)]
        make(MemoryStore(lines=lines)).fill_login_sources(rows)
        self.assertEqual((rows[0]["from_ip"], rows[0].get("from_syslog")), ("198.51.100.4", True))
        self.assertEqual(rows[1]["from_ip"], "1.1.1.1")

    def test_dismiss_note(self):
        store = MemoryStore()
        self.assertTrue(make(store).dismiss_note("dropped"))
        self.assertFalse(make(store).dismiss_note("other"))


class HardwareAlarmUseCaseTests(unittest.TestCase):
    def store(self):
        s = MemoryStore()
        s.alarms = [{"id": 1, "device_ip": "10.0.0.1", "kind": "power", "part": "PWR1", "text": "DEVM/1/...",
                     "first_at": NOW, "last_at": NOW, "count": 2},
                    {"id": 2, "device_ip": "10.0.0.7", "kind": "cpu", "part": "", "text": "%SYS-1-CPU...",
                     "first_at": NOW, "last_at": NOW, "count": 1}]
        return s

    def test_rows_are_named_and_labelled(self):
        data = make(self.store()).hardware_alarms()
        self.assertEqual(data["count"], 2)
        self.assertEqual([(r["name"], r["label"], r["severity"]) for r in data["rows"]],
                         [("core-sw", "Power supply PWR1", "critical"), ("", "CPU", "warning")])

    def test_notices_and_dismiss(self):
        uc = make(self.store())
        self.assertEqual([(n["key"], n["detail"]) for n in uc.alarm_notices()],
                         [("hardware-power", "core-sw (PWR1)"), ("hardware-cpu", "10.0.0.7")])
        self.assertEqual(uc.dismiss_alarm(1, "admin")["part"], "PWR1")
        self.assertIsNone(uc.dismiss_alarm(99, "admin"))

    def test_power_fan_and_temperature_ring_until_silenced(self):
        s = self.store()
        s.alarms.append({"id": 3, "device_ip": "10.0.0.1", "kind": "fan", "part": "2", "text": "fan 2 failed",
                         "first_at": NOW, "last_at": NOW, "count": 1})
        uc = make(s)
        out = uc.ringing()
        self.assertTrue(out["sound"])
        self.assertEqual([(r["id"], r["name"], r["label"]) for r in out["rows"]],
                         [(1, "core-sw", "Power supply PWR1"), (3, "core-sw", "Fan 2")])   # CPU never rings
        self.assertEqual(uc.silence_alarm(1, "op")["part"], "PWR1")
        self.assertIsNone(uc.silence_alarm(1, "op"))                                    # rings no more
        self.assertEqual([r["id"] for r in uc.ringing()["rows"]], [3])
        self.assertEqual(uc.silence_all_alarms("op"), 1)
        self.assertEqual(uc.ringing()["rows"], [])
        self.assertEqual(uc.hardware_alarms()["count"], 3)                              # still open

    def test_ring_switch_off(self):
        s = self.store()
        s.sound = False
        self.assertEqual(make(s).ringing(), {"sound": False, "rows": []})

    def test_no_alarms(self):
        self.assertEqual(make().hardware_alarms(), {"count": 0, "rows": []})
        self.assertEqual(make().alarm_notices(), [])
        self.assertEqual(make().ringing(), {"sound": True, "rows": []})


if __name__ == "__main__":
    unittest.main()
