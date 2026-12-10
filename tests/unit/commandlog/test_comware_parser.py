"""Session Log: HPE Comware / H3C syslog lines -> events, and a refused login never becomes a session."""
import unittest
from datetime import datetime, timedelta, timezone

from domain.commandlog.sessions import assemble
from domain.commandlog.syslog_parsers import parse

HEAD = "<189>Dec  9 15:30:26 2026 core-sw-01 "
NOW = datetime(2026, 12, 9, 9, 31, tzinfo=timezone.utc)


def ev(line, vendor="comware"):
    e = parse(HEAD + line, vendor)
    return e and (e["vendor"], e["kind"], e["username"], e["source_ip"], e["command"])


def sessions_of(lines):
    """[(seconds before NOW, line)] -> sessions built from them."""
    events = []
    for i, (ago, line) in enumerate(lines):
        e = parse(HEAD + line, "comware")
        if e:
            events.append({**e, "id": i + 1, "ts": NOW - timedelta(seconds=ago), "device_ip": "10.252.0.170"})
    return assemble(events, NOW - timedelta(hours=24), NOW)


class ComwareParserTests(unittest.TestCase):
    def test_commands(self):
        self.assertEqual(ev("%%10SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=10.0.0.5-User=shamim; Command is display "
                            "interface brief"), ("comware", "command", "shamim", "10.0.0.5", "display interface brief"))
        self.assertEqual(ev("%%10SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=10.0.0.5-User=shamim; Command is "
                            "undo shutdown"), ("comware", "change", "shamim", "10.0.0.5", "undo shutdown"))

    def test_user_name_with_a_dash(self):
        self.assertEqual(ev("%%10SHELL/6/SHELL_CMD: -Line=vty1-IPAddr=10.0.0.5-User=noc-admin; Command is "
                            "system-view"), ("comware", "command", "noc-admin", "10.0.0.5", "system-view"))

    def test_command_without_a_user_name_is_skipped(self):
        self.assertIsNone(ev("%%10SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=10.0.0.5-User=**; Command is display "
                             "version"))

    def test_login_and_logout(self):
        self.assertEqual(ev("%%10SHELL/5/SHELL_LOGIN: shamim logged in from 10.0.0.5."),
                         ("comware", "login", "shamim", "10.0.0.5", ""))
        self.assertEqual(ev("%%10SHELL/5/SHELL_LOGOUT: shamim logged out from 10.0.0.5."),
                         ("comware", "logout", "shamim", "10.0.0.5", ""))
        self.assertEqual(ev("%%10SHELL/5/SHELL_LOGIN: -Line=vty0-IPAddr=10.0.0.5-User=shamim; shamim logged in "
                            "from 10.0.0.5."), ("comware", "login", "shamim", "10.0.0.5", ""))

    def test_login_that_names_only_the_line_is_skipped(self):
        self.assertIsNone(ev("%%10SHELL/5/SHELL_LOGIN: VTY logged in from 10.0.0.5."))

    def test_failed_logins(self):
        self.assertEqual(ev("%%10SSHS/6/SSHS_AUTH_FAIL: SSH user ayesha (IP: 192.168.99.132) didn't pass public "
                            "key authentication for wrong public key algorithm."),
                         ("comware", "login-failed", "ayesha", "192.168.99.132", "ssh"))
        self.assertEqual(ev("%%10SSHS/6/SSHS_LOG: Authentication failed for user ayesha from 192.168.99.132 port "
                            "50112 because of invalid username or wrong password."),
                         ("comware", "login-failed", "ayesha", "192.168.99.132", "ssh"))
        self.assertEqual(ev("%%10LOGIN/5/LOGIN_FAILED: ayesha failed to log in from 192.168.99.132."),
                         ("comware", "login-failed", "ayesha", "192.168.99.132", ""))
        self.assertEqual(ev("%%10SHELL/5/SHELL_LOGINFAIL: ayesha failed to log in from 192.168.99.132."),
                         ("comware", "login-failed", "ayesha", "192.168.99.132", ""))

    def test_found_without_the_nas_vendor(self):
        self.assertEqual(ev("%%10SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=10.0.0.5-User=shamim; Command is display "
                            "version", ""), ("comware", "command", "shamim", "10.0.0.5", "display version"))
        self.assertEqual(ev("%%10SSHS/6/SSHS_AUTH_FAIL: SSH user ayesha (IP: 192.168.99.132) didn't pass public "
                            "key authentication.", ""), ("comware", "login-failed", "ayesha", "192.168.99.132", "ssh"))

    def test_unrelated_messages(self):
        self.assertIsNone(ev("%%10IFNET/3/PHY_UPDOWN: Physical state on the interface GigabitEthernet1/0/1 "
                             "changed to up."))
        self.assertIsNone(ev("%%10SSHS/6/SSHS_CONNECT: SSH user shamim (IP: 10.0.0.5) connected to the server "
                             "successfully."))
        self.assertIsNone(ev("%%10SSHS/6/SSHS_DISCONNECT: SSH user ayesha (IP: 192.168.99.132) disconnected from "
                             "the server."))


class ComwareRefusedLoginTests(unittest.TestCase):
    def test_refused_login_and_its_disconnect_make_no_session(self):
        out, totals = sessions_of([
            (30, "%%10SSHS/6/SSHS_LOG: Authentication failed for user ayesha from 192.168.99.132 port 50112 "
                 "because of invalid username or wrong password."),
            (29, "%%10LOGIN/5/LOGIN_FAILED: ayesha failed to log in from 192.168.99.132."),
            (28, "%%10SSHS/6/SSHS_DISCONNECT: SSH user ayesha (IP: 192.168.99.132) disconnected from the server.")])
        self.assertEqual((out, totals["active"]), ([], 0))

    def test_login_commands_logout_is_one_session(self):
        out, _ = sessions_of([
            (300, "%%10SHELL/5/SHELL_LOGIN: shamim logged in from 10.0.0.5."),
            (200, "%%10SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=10.0.0.5-User=shamim; Command is display version"),
            (100, "%%10SHELL/5/SHELL_LOGOUT: shamim logged out from 10.0.0.5.")])
        self.assertEqual([s["status"] for s in out], ["closed"])


if __name__ == "__main__":
    unittest.main()
