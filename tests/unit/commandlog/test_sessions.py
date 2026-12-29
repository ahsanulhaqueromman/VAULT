"""Session Log: events -> sessions (domain/commandlog/sessions.py), without a database."""
import unittest
from datetime import datetime, timedelta, timezone

from domain.commandlog.sessions import assemble, build, split_by_source

T0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)


def at(seconds):
    return T0 + timedelta(seconds=seconds)


def ev(seconds, kind, command="", source="", user="ahsan", **extra):
    return {"id": 1, "ts": at(seconds), "username": user, "device_ip": "203.0.113.10", "kind": kind,
            "command": command, "source_ip": source, "result": "", **extra}


def radius_login(seconds, source="10.10.10.7"):
    return ev(seconds, "login", source=source, id=0, radius=True)


def radius_stop(seconds, started):
    return ev(seconds, "logout", id=0, radius=True, started=None if started is None else at(started))


def shape(sessions):
    """(closed, end in seconds or None) per session, oldest first."""
    return [(s["closed"], s["end"] and int((s["end"] - T0).total_seconds())) for s in sessions]


class RadiusRefreshTests(unittest.TestCase):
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
        sessions = build([radius_login(0), radius_stop(300, -5000)])
        self.assertEqual(shape(sessions), [(True, 300), (False, None)])
        self.assertEqual(sessions[0]["start"], at(-5000))
        self.assertFalse(sessions[0]["login_seen"])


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
    def test_concurrent_logins_do_not_claim_an_addressless_command(self):
        first, second = "192.0.2.11", "192.0.2.12"
        items = [ev(0, "login", source=first), ev(0, "login", source=second),
                 ev(1, "command", "show version", source=first), ev(2, "change", "description campus"),
                 ev(3, "command", "show clock", source=second), ev(4, "logout", source=first),
                 ev(5, "command", "show interfaces")]
        sessions, totals = assemble(items, at(-60), at(10), with_events=True)
        self.assertEqual(len({s["key"] for s in sessions}), 3)
        self.assertEqual(totals["active"], 1)
        commands = {s["source_ip"]: [e["command"] for e in s["events"]] for s in sessions}
        self.assertEqual(commands, {first: ["show version"], second: ["show clock", "show interfaces"],
                                    "": ["description campus"]})
        unknown = next(s for s in sessions if not s["source_ip"])
        self.assertEqual(unknown["status"], "unmatched")
        self.assertTrue(unknown["events"][0]["ambiguous_source"])

    def test_two_people_on_one_account_get_a_session_each(self):
        items = [ev(0, "login", source="10.0.0.1"), ev(5, "login", source="10.0.0.2"),
                 ev(10, "command", "show run", source="10.0.0.1")]
        streams = split_by_source(items)
        self.assertEqual(sorted(len(s) for s in streams), [1, 2])

    def test_a_login_without_an_address_is_one_session_with_the_next_action(self):
        # RADIUS login with no Calling-Station-Id (any vendor); the address comes from the commands that follow.
        # An earlier address that never logged out must not take the new login.
        items = [radius_login(0, ""), ev(10, "change", "sysname x", source="203.0.113.80"),
                 radius_login(900, ""), ev(905, "command", "display cur", source="192.168.99.132"),
                 ev(910, "change", "vlan 10", source="192.168.99.132"), radius_stop(1000, 900)]
        sessions, totals = assemble(items, at(-60), at(1010))
        self.assertEqual(totals["sessions"], 2)
        by_src = {s["source_ip"]: s for s in sessions}
        self.assertEqual(set(by_src), {"203.0.113.80", "192.168.99.132"})
        new = by_src["192.168.99.132"]
        self.assertEqual((new["start"], new["changes"], new["commands"], new["status"]), (at(900), 1, 1, "closed"))
        self.assertEqual(by_src["203.0.113.80"]["start"], at(0))


class RadiusStopTests(unittest.TestCase):
    def test_a_stop_ends_a_login_reported_twice(self):
        # RADIUS Access-Accept at 0 s, the device's own login line 1 s later; the accounting Start is nearest the
        # RADIUS copy: the Stop still ends the session (it used to be ignored: "No logout")
        events = [radius_login(0), ev(1, "login", source="10.10.10.7"), ev(60, "command", "show version"),
                  radius_stop(600, 0)]
        self.assertEqual(shape(build(events)), [(True, 600)])
        huawei = [radius_login(0), ev(1, "login", source="10.10.10.7"), ev(1, "login", "radius", "10.10.10.7"),
                  ev(60, "change", "vlan 10"), radius_stop(600, 0)]
        self.assertEqual(shape(build(huawei)), [(True, 600)])

    def test_the_stop_of_an_earlier_login_leaves_a_reconnect_open(self):
        events = [radius_login(0), ev(30, "command", "show version"), radius_login(200), radius_stop(201, 0)]
        self.assertEqual(shape(build(events)), [(True, 201), (False, None)])


class SavedStateTests(unittest.TestCase):
    def saved(self, *events):
        sessions, _ = assemble([ev(0, "login", source="10.0.0.1"), *events], at(-60), at(600))
        return sessions[0]["saved"]

    def test_saved_after_the_last_change_on_every_vendor(self):
        self.assertIsNone(self.saved(ev(5, "command", "display version", vendor="huawei")))
        self.assertFalse(self.saved(ev(5, "change", "vlan 10", vendor="huawei")))
        self.assertTrue(self.saved(ev(5, "change", "vlan 10", vendor="huawei"), ev(9, "change", "save", vendor="huawei")))
        self.assertFalse(self.saved(ev(5, "change", "save", vendor="huawei"), ev(9, "change", "vlan 20", vendor="huawei")))
        self.assertTrue(self.saved(ev(5, "change", "hostname R1", vendor="cisco"),
                                   ev(9, "change", "write memory", vendor="cisco")))
        self.assertTrue(self.saved(ev(5, "change", "set system host-name mx1", vendor="juniper"),
                                   ev(9, "change", "commit", vendor="juniper")))
        self.assertTrue(self.saved(ev(5, "change", "/ip address add address=10.1.1.1/24", vendor="mikrotik")))
        self.assertTrue(self.saved(ev(5, "change", "Edit system.interface port1", vendor="fortinet")))

    def test_huawei_answer_to_the_save_prompt(self):
        hw = lambda s, c: ev(s, "change", c, vendor="huawei")
        self.assertTrue(self.saved(hw(5, "vlan 10"), hw(9, "save"), hw(11, "y")))
        self.assertFalse(self.saved(hw(5, "vlan 10"), hw(9, "save"), hw(11, "n")))     # N: not saved

    def test_saves_and_their_echo_lines_are_not_counted_as_changes(self):
        def changes(*events):
            sessions, _ = assemble([ev(0, "login", source="10.0.0.1"), *events], at(-60), at(600))
            return sessions[0]["changes"], sessions[0]["saved"]
        jun = lambda s, c: ev(s, "change", c, vendor="juniper")
        self.assertEqual(changes(jun(5, "set system host-name mx1"), jun(9, "commit"), jun(9, "commit (comment: none)"),
                                 jun(10, 'set: [system host-name] "a" -> "mx1"')), (1, True))
        cis = lambda s, c: ev(s, "change", c, vendor="cisco")
        self.assertEqual(changes(cis(5, "write memory")), (0, None))                  # a save alone changes nothing
        self.assertEqual(changes(cis(5, "hostname R1"), cis(8, "configuration finished (from console)"),
                                 cis(9, "copy system:/running-config nvram:startup-config")), (1, True))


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

    def test_parser_edge_cases_group_b(self):
        from domain.commandlog.syslog_parsers import is_change, parse, saves_config

        # Bare Cisco "sh" is shutdown (change), whereas "sh run" / "sho ver" are read-only
        self.assertTrue(is_change("sh"))
        self.assertFalse(is_change("sh run"))
        self.assertFalse(is_change("sho ver"))

        # Juniper UI_COMMIT_CONFIRMED is never treated as finalized save
        ev_conf = parse("<189>Dec 9 15:30:26 mx1 mgd[1]: UI_COMMIT_CONFIRMED: User 'shamim' requested 'commit confirmed' operation", "juniper")
        self.assertIsNotNone(ev_conf)
        self.assertFalse(saves_config("juniper", ev_conf["command"]))

        # Fortinet end-user VPN tunnel logs are ignored
        vpn_log = '<189>date=2026-12-09 time=15:30:26 devname="FGT-01" logid="0101039947" type="event" subtype="vpn" user="vpnuser" action="tunnel-up"'
        self.assertIsNone(parse(vpn_log, "fortinet"))


if __name__ == "__main__":
    unittest.main()


class ConfigModeAndLongIdleRegressionTests(unittest.TestCase):
    def test_legacy_config_mode_row_is_command_in_derived_report_only(self):
        items=[ev(1,"change","edit",vendor="juniper"),ev(2,"change","configure terminal",vendor="cisco"),
               ev(3,"change","config system interface",vendor="fortinet")]
        sessions,totals=assemble(items,at(0),at(30),with_events=True)
        self.assertEqual(totals["changes"],0)
        self.assertEqual(totals["commands"],3)
        self.assertIsNone(sessions[0]["saved"])
        self.assertTrue(all(e["kind"]=="command" for e in sessions[0]["events"]))
        self.assertTrue(all(e["kind"]=="change" for e in items))
        from domain.commandlog.syslog_parsers import change_state
        self.assertEqual(change_state([(e["device_ip"],e["ts"],e["vendor"],e["command"],e["result"]) for e in items]),({}, {}, set()))

    def test_mode_exits_keep_exact_commands_without_counting_changes_or_closing_session(self):
        for vendor, entry, leave in (
            ("huawei", "system-view", "quit"), ("comware", "system-view", "return"),
            ("cisco", "conf t", "end"), ("bdcom", "config", "exit"),
            ("juniper", "edit", "exit configuration-mode"), ("fortinet", "config system interface", "end"),
        ):
            with self.subTest(vendor=vendor):
                items = [radius_login(0), ev(1, "command", "show clock", vendor=vendor),
                         ev(2, "change", entry, vendor=vendor), ev(3, "change", leave, vendor=vendor),
                         ev(4, "command", "quit", vendor=vendor)]
                sessions, totals = assemble(items, at(0), at(30), with_events=True)
                session, = sessions
                self.assertEqual((totals["changes"], totals["commands"], totals["mode_commands"]), (0, 4, 3))
                self.assertEqual(session["status"], "active")
                self.assertIsNone(session["saved"])
                self.assertEqual([e["command"] for e in session["events"]], ["show clock", entry, leave, "quit"])
                self.assertEqual([e.get("mode_action") for e in session["events"]],
                                 [None, "config-entry", "mode-exit", "mode-exit"])
                self.assertEqual(items[2]["kind"], "change")
                self.assertEqual(items[3]["kind"], "change")
                sessions, _ = assemble(items + [radius_stop(5, 0)], at(0), at(30), with_events=True)
                self.assertEqual(sessions[0]["status"], "closed")

    def test_accounting_held_session_keeps_commands_across_idle_gap(self):
        items=[radius_login(0),ev(7200,"command","show run",source="10.10.10.7")]
        sessions,totals=assemble(items,at(3600),at(7210),with_events=True,
                                online=[("ahsan","203.0.113.10",at(0))])
        self.assertEqual(totals["sessions"],1)
        self.assertEqual((sessions[0]["start"],sessions[0]["status"],sessions[0]["commands"]),(at(0),"active",1))
        # Without trusted accounting, the old session is not silently held open.
        other,_=assemble(items,at(3600),at(7210),with_events=True)
        self.assertEqual(other[0]["start"],at(7200))


class SessionReliabilityTests(unittest.TestCase):
    def test_rapid_relogin_with_cross_source_duplicate_and_delayed_stop(self):
        for vendor in ("cisco", "huawei", "juniper", "mikrotik", "fortinet", "arista", "comware", "bdcom",
                       "vsol", "omada", "dell"):
            with self.subTest(vendor=vendor):
                source = "192.0.2.10"
                events = [radius_login(0, source), ev(.1, "login", source=source, vendor=vendor),
                          ev(1, "logout", source=source, vendor=vendor), radius_login(2, source),
                          ev(2.1, "login", source=source, vendor=vendor), radius_stop(2.5, 0),
                          ev(3, "command", "show status", source=source, vendor=vendor),
                          ev(4, "logout", source=source, vendor=vendor), radius_stop(4.8, 2)]
                sessions, totals = assemble(events, at(-1), at(5), with_events=True)
                self.assertEqual(totals["sessions"], 2)
                old, new = sorted(sessions, key=lambda session: session["start"])
                self.assertEqual((old["start"], old["end"], old["status"]), (at(0), at(1), "closed"))
                self.assertEqual((new["start"], new["end"], new["status"], new["commands"]),
                                 (at(2), at(4), "closed", 1))

    def test_rapid_radius_accepts_and_overlapping_stops_remain_distinct(self):
        events = [radius_login(0), radius_login(2), radius_stop(2.5, 0), radius_stop(4, 2)]
        sessions, totals = assemble(events, at(-1), at(5), limit=None)
        self.assertEqual(totals["sessions"], 2)
        self.assertEqual([(s["start"], s["end"], s["status"]) for s in reversed(sessions)],
                         [(at(0), at(2.5), "closed"), (at(2), at(4), "closed")])

    def test_vendor_copy_after_first_command_does_not_split_login(self):
        events = [radius_login(0), ev(1, "command", "show version"), ev(2, "login"), radius_stop(10, 0)]
        sessions, totals = assemble(events, at(-1), at(11), with_events=True)
        self.assertEqual(totals["sessions"], 1)
        self.assertEqual((sessions[0]["commands"], sessions[0]["status"]), (1, "closed"))

    def test_long_closed_session_keeps_idle_commands(self):
        events = [radius_login(0), ev(3600, "command", "show version"),
                  ev(7200, "command", "show clock"), radius_stop(10800, 0)]
        sessions, totals = assemble(events, at(1000), at(11000), with_events=True)
        self.assertEqual((totals["sessions"], totals["active"], totals["commands"]), (1, 0, 2))
        self.assertEqual((sessions[0]["start"], sessions[0]["end"], sessions[0]["status"]),
                         (at(0), at(10800), "closed"))

    def test_accounting_without_observed_login_is_not_lost(self):
        items = [radius_stop(7200, 0), radius_stop(7203, 2)]
        sessions, totals = assemble(items, at(3600), at(7210), limit=None)
        self.assertEqual((totals["sessions"], totals["active"]), (2, 0))
        self.assertEqual({s["start"] for s in sessions}, {at(0), at(2)})
        self.assertTrue(all(s["status"] == "closed" and not s["login_seen"] for s in sessions))

    def test_two_source_less_logins_use_accounting_sources(self):
        first, second = "192.0.2.4", "192.0.2.5"
        events = [radius_login(0, ""), radius_login(100, ""),
                  {**radius_stop(200, 0), "source_ip": first}, {**radius_stop(300, 100), "source_ip": second}]
        sessions, totals = assemble(events, at(-1), at(301), limit=None)
        self.assertEqual(totals["sessions"], 2)
        self.assertEqual({s["source_ip"]: (s["start"], s["end"]) for s in sessions},
                         {first: (at(0), at(200)), second: (at(100), at(300))})

    def test_source_aware_open_accounting_preserves_concurrent_logins(self):
        first, second = "192.0.2.4", "192.0.2.5"
        events = [radius_login(0, ""), radius_login(5, ""), ev(4000, "command", "show clock", source=second)]
        online = [("ahsan", "203.0.113.10", at(0), first), ("ahsan", "203.0.113.10", at(5), second)]
        sessions, totals = assemble(events, at(3600), at(4001), online=online, limit=None)
        self.assertEqual((totals["sessions"], totals["active"]), (2, 2))
        self.assertEqual({s["source_ip"]: s["start"] for s in sessions}, {first: at(0), second: at(5)})

    def test_thousands_of_busy_account_sessions_are_all_counted(self):
        events = [event for i in range(4000) for event in (radius_login(i * 10), radius_stop(i * 10 + 4, i * 10))]
        sessions, totals = assemble(events, at(-1), at(40000), limit=None)
        self.assertEqual((len(sessions), totals["sessions"], totals["active"]), (4000, 4000, 0))
        self.assertEqual(len({s["key"] for s in sessions}), 4000)

    def test_delayed_device_logout_does_not_close_new_accounting_session(self):
        events = [radius_login(0), radius_stop(1, 0), radius_login(2), ev(2.1, "logout"),
                  ev(2.2, "login"), ev(3, "command", "show version"), radius_stop(4, 2)]
        sessions, totals = assemble(events, at(-1), at(5), with_events=True)
        self.assertEqual((totals["sessions"], totals["active"], totals["commands"]), (2, 0, 1))
        self.assertEqual([(s["start"], s["end"]) for s in reversed(sessions)], [(at(0), at(1)), (at(2), at(4))])

    def test_previous_radius_stop_does_not_hide_reconnected_active_source(self):
        first, second = "192.0.2.4", "192.0.2.5"
        items = [radius_login(0, first), radius_login(1, second), radius_login(2, first),
                 {**radius_stop(3, 0), "source_ip": first}, ev(4, "command", "show clock")]
        sessions, _ = assemble(items, at(-1), at(5), with_events=True, limit=None)
        command_session, = [s for s in sessions if s["commands"]]
        self.assertEqual(command_session["status"], "unmatched")
        self.assertTrue(command_session["events"][0]["ambiguous_source"])

    def test_concurrent_accounting_sessions_from_same_source_remain_active(self):
        source = "192.0.2.4"
        events = [radius_login(0, source), radius_login(2, source)]
        online = [("ahsan", "203.0.113.10", at(0), source), ("ahsan", "203.0.113.10", at(2), source)]
        sessions, totals = assemble(events, at(3600), at(4000), online=online, limit=None)
        self.assertEqual((len(sessions), totals["active"]), (2, 2))
