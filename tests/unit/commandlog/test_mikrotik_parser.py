"""Session Log: MikroTik RouterOS 6 / 7 syslog lines -> events."""
import unittest

from data_access.commandlog.syslog_parsers import parse

HEAD = "<30>Nov 23 10:41:05 MikroTik "


def ev(line):
    e = parse(HEAD + line, "mikrotik")
    return e and (e["kind"], e["username"], e["source_ip"], e["command"])


class MikroTikParserTests(unittest.TestCase):
    def test_login_logout_and_failure(self):
        self.assertEqual(ev("system,info,account user shamim logged in from 10.0.0.5 via ssh"),
                         ("login", "shamim", "10.0.0.5", "ssh"))
        self.assertEqual(ev("system,info,account user shamim logged out from 10.0.0.5 via winbox"),
                         ("logout", "shamim", "10.0.0.5", "winbox"))
        self.assertEqual(ev("system,error,critical login failure for user x from 10.0.0.5 via ssh"),
                         ("login-failed", "x", "10.0.0.5", "ssh"))

    def test_login_with_trailing_text_ipv6_and_console(self):
        self.assertEqual(ev("system,info,account user shamim logged in from 10.0.0.5 via ssh, rule:none"),
                         ("login", "shamim", "10.0.0.5", "ssh"))
        self.assertEqual(ev("system,info,account user shamim logged in from 2001:db8::5 via ssh"),
                         ("login", "shamim", "2001:db8::5", "ssh"))
        self.assertEqual(ev("system,info,account user shamim logged in via local"),
                         ("login", "shamim", "", "local"))

    def test_change_routeros6(self):
        self.assertEqual(
            ev("system,info ip address added by ssh:shamim@10.0.0.5 (*5 = /ip address add address=10.1.1.1/24)"),
            ("change", "shamim", "10.0.0.5", "/ip address add address=10.1.1.1/24"))
        self.assertEqual(ev("system,info ip address added by shamim"), ("change", "shamim", "", "ip address added"))

    def test_change_routeros7_action_number(self):
        self.assertEqual(
            ev("system,info address added by winbox-3.41/tcp-msg(winbox):shamim@10.0.0.5/action:12 "
               "(/ip address add address=1.1.1.1/24 interface=ether2)"),
            ("change", "shamim", "10.0.0.5", "/ip address add address=1.1.1.1/24 interface=ether2"))

    def test_change_from_ipv6(self):
        self.assertEqual(ev("system,info interface ether1 changed by ssh:shamim@2001:db8::5 "
                            "(/interface set ether1 disabled=yes)"),
                         ("change", "shamim", "2001:db8::5", "/interface set ether1 disabled=yes"))

    def test_unrelated_message(self):
        self.assertIsNone(ev("interface,info ether1 link up (speed 1G, full duplex)"))


if __name__ == "__main__":
    unittest.main()
