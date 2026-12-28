"""Session Log: Huawei VRP syslog lines -> events."""
import unittest
from datetime import datetime, timedelta, timezone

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

    def test_log_on_and_log_off_records_are_login_and_logout(self):
        f = 'Task=VT0, Ip=192.168.99.132, VpnName=, User=rommon, AuthenticationMethod="RADIUS", Command="{}", Result={}'
        self.assertEqual(ev(f.format("log on", "Success")), ("login", "rommon", "192.168.99.132", "radius"))
        self.assertEqual(ev(f.format("log on", "Fail"))[0], "login-failed")
        self.assertEqual(ev(f.format("log off", "Success")), ("logout", "rommon", "192.168.99.132", ""))
        self.assertEqual(login_record("log off"), "logout")
        self.assertIsNone(login_record("logon-mode x"))

    def test_quit_or_closed_window_ends_the_session_at_once(self):
        f = ('(Task=VT0, Ip=192.168.99.132, VpnName=, User=rommon, AuthenticationMethod="RADIUS", Command="{}", '
             'Result=Success)')
        t0 = datetime(2026, 12, 9, 9, 57, 29, tzinfo=timezone.utc)
        events = [{**parse(HEAD + f.format(c), "huawei"), "id": i, "ts": t0 + timedelta(seconds=s),
                   "device_ip": "10.252.0.150"}
                  for i, (c, s) in enumerate((("log on", 0), ("display current-configuration", 49), ("log off", 255)))]
        sessions, totals = assemble(events, t0 - timedelta(hours=1), t0 + timedelta(seconds=260))
        self.assertEqual([(s["status"], s["changes"], s["commands"], s["duration"]) for s in sessions],
                         [("closed", 0, 1, 255)])
        self.assertEqual(totals["active"], 0)

    def test_refused_login_makes_no_session(self):
        e = parse(HEAD + '(Task=VT1, Ip=192.168.99.132, VpnName=, User=ayesha, AuthenticationMethod="RADIUS", '
                         'Command="log on fail", Result=Fail)', "huawei")
        now = datetime(2026, 12, 9, 9, 30, 30, tzinfo=timezone.utc)
        event = {**e, "id": 1, "ts": now, "device_ip": "10.252.0.150"}
        sessions, totals = assemble([event], now.replace(hour=0), now)
        self.assertEqual(sessions, [])
        self.assertEqual(totals["active"], 0)

    def test_ssh_lock_and_timeout_are_not_successful_logins(self):
        locked = parse("SSH/4/SSH_USER_LOCK(l): The SSH user was locked. (UserName=admin, IPAddress=10.0.0.5)", "huawei")
        self.assertEqual(locked["kind"], "login-failed")
        timeout = parse("SSH/5/SSH_USER_TIMEOUT(l): User timed out. (UserName=admin, IPAddress=10.0.0.5)", "huawei")
        self.assertEqual(timeout["kind"], "logout")
        # mixed-vendor fallback when vendor hint does not match
        fallback = parse("SSH/4/SSH_USER_LOCK(l): The SSH user was locked. (UserName=admin, IPAddress=10.0.0.5)", "cisco")
        self.assertEqual(fallback["kind"], "login-failed")


if __name__ == "__main__":
    unittest.main()
