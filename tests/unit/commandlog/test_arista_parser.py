"""Session Log: Arista EOS syslog lines -> events, and a refused login never becomes a session."""
import unittest
from datetime import datetime, timedelta, timezone

from domain.commandlog.sessions import assemble
from domain.commandlog.syslog_parsers import parse

HEAD = "<189>Dec  9 15:30:26 leaf-sw-01 "
NOW = datetime(2026, 12, 9, 9, 31, tzinfo=timezone.utc)


def ev(line, vendor="arista"):
    e = parse(HEAD + line, vendor)
    return e and (e["vendor"], e["kind"], e["username"], e["source_ip"], e["command"])


def sessions_of(lines):
    """[(seconds before NOW, line)] -> sessions built from them."""
    events = []
    for i, (ago, line) in enumerate(lines):
        e = parse(HEAD + line, "arista")
        if e:
            events.append({**e, "id": i + 1, "ts": NOW - timedelta(seconds=ago), "device_ip": "10.252.0.160"})
    return assemble(events, NOW - timedelta(hours=24), NOW)


class AristaParserTests(unittest.TestCase):
    def test_login_logout_and_failure(self):
        self.assertEqual(ev("Aaa: %AAA-5-LOGIN: Login from 10.0.0.5 on vty3 for user 'shamim' succeeded"),
                         ("arista", "login", "shamim", "10.0.0.5", ""))
        self.assertEqual(ev("Aaa: %AAA-5-LOGOUT: Logout from 10.0.0.5 on vty3 for user 'shamim'"),
                         ("arista", "logout", "shamim", "10.0.0.5", ""))
        self.assertEqual(ev("Aaa: %AAA-4-LOGIN_FAILED: Login from 10.0.0.5 on vty3 for user 'ayesha' failed: "
                            "bad password"), ("arista", "login-failed", "ayesha", "10.0.0.5", ""))

    def test_console_login_has_no_address(self):
        self.assertEqual(ev("Aaa: %AAA-5-LOGIN: Login from console on ttyS0 for user shamim succeeded"),
                         ("arista", "login", "shamim", "", ""))

    def test_command_accounting(self):
        self.assertEqual(ev("Aaa: %ACCOUNTING-6-CMD: shamim vty3 10.0.0.5 stop task_id=7 start_time=1765272610.0 "
                            "timezone=UTC service=shell priv-lvl=15 cmd=show version"),
                         ("arista", "command", "shamim", "10.0.0.5", "show version"))
        self.assertEqual(ev("Aaa: %ACCOUNTING-6-CMD: shamim vty3 10.0.0.5 stop task_id=8 start_time=1765272620.0 "
                            "timezone=UTC service=shell priv-lvl=15 cmd=interface Ethernet1 <cr>"),
                         ("arista", "change", "shamim", "10.0.0.5", "interface Ethernet1"))

    def test_command_start_record_is_not_counted_twice(self):
        self.assertIsNone(ev("Aaa: %ACCOUNTING-6-CMD: shamim vty3 10.0.0.5 start task_id=7 "
                             "start_time=1765272610.0 timezone=UTC service=shell priv-lvl=15 cmd=show version"))

    def test_exec_accounting_is_login_and_logout(self):
        self.assertEqual(ev("Aaa: %ACCOUNTING-6-EXEC: shamim vty3 10.0.0.5 start task_id=4 "
                            "start_time=1765272600.0 timezone=UTC service=shell"),
                         ("arista", "login", "shamim", "10.0.0.5", ""))
        self.assertEqual(ev("Aaa: %ACCOUNTING-6-EXEC: shamim vty3 10.0.0.5 stop task_id=4 "
                            "start_time=1765272600.0 timezone=UTC service=shell elapsed_time=95.0"),
                         ("arista", "logout", "shamim", "10.0.0.5", ""))

    def test_configuration_mode_and_change(self):
        self.assertEqual(ev("ConfigAgent: %SYS-5-CONFIG_E: Enter configuration mode from console by shamim on "
                            "vty3 (10.0.0.5)"), ("arista", "command", "shamim", "10.0.0.5", "configure (from console)"))
        self.assertEqual(ev("ConfigAgent: %SYS-5-CONFIG_I: Configured from console by shamim on vty3 (10.0.0.5)"),
                         ("arista", "change", "shamim", "10.0.0.5", "configuration finished (from console)"))

    def test_found_without_the_nas_vendor(self):
        self.assertEqual(ev("Aaa: %AAA-4-LOGIN_FAILED: Login from 10.0.0.5 on vty3 for user 'ayesha' failed", ""),
                         ("arista", "login-failed", "ayesha", "10.0.0.5", ""))

    def test_unrelated_message(self):
        self.assertIsNone(ev("Ebra: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state to up"))
        self.assertIsNone(ev("Aaa: %AAA-5-LOGIN: Login from 10.0.0.5 on vty3"))


class AristaRefusedLoginTests(unittest.TestCase):
    def test_refused_login_makes_no_session(self):
        out, totals = sessions_of([
            (30, "Aaa: %AAA-4-LOGIN_FAILED: Login from 192.168.99.132 on vty3 for user 'ayesha' failed")])
        self.assertEqual((out, totals["active"]), ([], 0))

    def test_login_commands_logout_is_one_session(self):
        out, _ = sessions_of([
            (300, "Aaa: %AAA-5-LOGIN: Login from 10.0.0.5 on vty3 for user 'shamim' succeeded"),
            (299, "Aaa: %ACCOUNTING-6-EXEC: shamim vty3 10.0.0.5 start task_id=4 start_time=1765272600.0 "
                  "timezone=UTC service=shell"),
            (200, "Aaa: %ACCOUNTING-6-CMD: shamim vty3 10.0.0.5 stop task_id=7 start_time=1765272610.0 "
                  "timezone=UTC service=shell priv-lvl=15 cmd=show version"),
            (100, "Aaa: %AAA-5-LOGOUT: Logout from 10.0.0.5 on vty3 for user 'shamim'")])
        self.assertEqual([s["status"] for s in out], ["closed"])


if __name__ == "__main__":
    unittest.main()
