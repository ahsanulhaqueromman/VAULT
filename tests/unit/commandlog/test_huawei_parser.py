"""Session Log: Huawei VRP syslog lines -> events."""
import unittest
from datetime import datetime, timezone

from domain.commandlog.sessions import assemble
from domain.commandlog.syslog_parsers import login_record, parse

HEAD = "<189>Dec 09 2026 15:30:26 Huawei %%01SHELL/5/CMDRECORD(s)[3]:Recorded command information. "


def ev(fields):
    e = parse(HEAD + "(" + fields + ")", "huawei")
    return e and (e["kind"], e["username"], e["source_ip"], e["command"])


class HuaweiParserTests(unittest.TestCase):
    def test_command_and_change(self):
        self.assertEqual(ev('Task=VT0, Ip=10.0.0.5, VpnName=, User=shamim, AuthenticationMethod="RADIUS", '
                            'Command="display interface brief", Result=Success'),
                         ("command", "shamim", "10.0.0.5", "display interface brief"))
        self.assertEqual(ev('Task=VT0, Ip=10.0.0.5, VpnName=, User=shamim, AuthenticationMethod="RADIUS", '
                            'Command="sysname core", Result=Success'),
                         ("change", "shamim", "10.0.0.5", "sysname core"))

    def test_refused_login_is_a_failed_login_not_a_change(self):
        # RADIUS Access-Reject (user not allowed on this device): Huawei records "log on fail"
        self.assertEqual(ev('Task=VT1, Ip=192.168.99.132, VpnName=, User=ayesha, AuthenticationMethod="RADIUS", '
                            'Command="log on fail", Result=Fail'),
                         ("login-failed", "ayesha", "192.168.99.132", "radius"))

    def test_accepted_login_record_is_a_login(self):
        self.assertEqual(ev('Task=VT1, Ip=192.168.99.132, VpnName=, User=ahsan, AuthenticationMethod="RADIUS", '
                            'Command="log on success", Result=Success'),
                         ("login", "ahsan", "192.168.99.132", "radius"))

    def test_login_record_only_matches_the_login_outcome(self):
        self.assertEqual(login_record("log on fail"), "login-failed")
        self.assertEqual(login_record("LOGON FAILED"), "login-failed")
        self.assertEqual(login_record("log on success"), "login")
        self.assertIsNone(login_record("info-center loghost 10.0.0.1"))
        self.assertIsNone(login_record("logbuffer size 512"))

    def test_refused_login_makes_no_session(self):
        e = parse(HEAD + '(Task=VT1, Ip=192.168.99.132, VpnName=, User=ayesha, AuthenticationMethod="RADIUS", '
                         'Command="log on fail", Result=Fail)', "huawei")
        now = datetime(2026, 12, 9, 9, 30, 30, tzinfo=timezone.utc)
        event = {**e, "id": 1, "ts": now, "device_ip": "10.252.0.150"}
        sessions, totals = assemble([event], now.replace(hour=0), now)
        self.assertEqual(sessions, [])
        self.assertEqual(totals["active"], 0)


if __name__ == "__main__":
    unittest.main()
