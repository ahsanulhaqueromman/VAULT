"""Conservative coverage for previously missing vendor login parsers.

Samples are synthetic/anonymized, not captures from VAULT production devices.
V-SOL login wording is observed on a V-SOL console, with symmetric logout/
failure variants exercised here (remote firmware wire format still needs a
capture). Omada login wording: official Omada SDN Controller User Guide 2020,
§8.5.2 and 2023 Monitor the Network guide; logout/failure variants are matched
only if they explicitly identify an administrator/controller. Dell OS10:
official ALM message reference and Dell Community sample SSH PAM payloads.
BDCOM: existing repository's Cisco-compatible tagged records.
"""
import unittest

from domain.commandlog.syslog_parsers import parse, saves_config, change_state


def check(message, vendor=""):
    event = parse(message, vendor)
    return None if event is None else (
        event["vendor"], event["kind"], event["username"], event["source_ip"], event["command"])


class AdditionalVendorParsersTests(unittest.TestCase):
    def test_bdcom_preserves_vendor_for_cisco_compatible_records(self):
        login = "<189>Dec 9 15:30:20 sw %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: alice] [Source: 192.0.2.3]"
        self.assertEqual(check(login, "bdcom"), ("bdcom", "login", "alice", "192.0.2.3", ""))
        self.assertEqual(check(login), ("cisco", "login", "alice", "192.0.2.3", ""))
        logout = "%SYS-6-LOGOUT: User alice has exited tty session 2(192.0.2.3)"
        self.assertEqual(check(logout, "bdcom"), ("bdcom", "logout", "alice", "192.0.2.3", ""))
        cmd = "%PARSER-5-CFGLOG_LOGGEDCMD: User:alice logged command:write all"
        event = parse(cmd, "bdcom")
        self.assertTrue(saves_config(event["vendor"], event["command"]))
        changes = [("r", 1, "bdcom", "hostname x", ""), ("r", 2, "bdcom", "write all", ""),
                   ("r", 3, "bdcom", "configuration finished (from vty0)", "")]
        self.assertEqual(change_state(changes)[:2], ({"r": [1]}, {"r": 3}))

    def test_vsol_native_distinct_categories(self):
        prefix = "<189>2026/12/09 15:30:26 "
        for line, kind in (
            ("User Login User alice logged in from 192.0.2.3 on vty", "login"),
            ("User Logout User alice logged out from 192.0.2.3 on vty", "logout"),
            ("User Login Failed User alice failed to log in from 192.0.2.3 on vty", "login-failed"),
        ):
            for hint in ("vsol", "v-sol", ""):
                self.assertEqual(check(prefix + line, hint), ("vsol", kind, "alice", "192.0.2.3", "vty"))

    def test_vsol_cisco_compatible_only_when_hinted(self):
        message = "%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: alice] [Source: 192.0.2.3]"
        self.assertEqual(check(message, "vsol"), ("vsol", "login", "alice", "192.0.2.3", ""))
        self.assertEqual(check(message), ("cisco", "login", "alice", "192.0.2.3", ""))

    def test_vsol_does_not_misclassify_subscriber_or_malformed_log(self):
        for line in ("ONU AUTH Success user alice on PON 1", "User Login User alice logged out from 192.0.2.3 on vty",
                     "User Login User alice logged in from 999.0.2.3 on vty", "User Login"):
            self.assertIsNone(parse(line, "vsol"), line)

    def test_native_looking_cli_text_does_not_override_tagged_command(self):
        for text in (
            "User Login User alice logged in from 192.0.2.3 on vty",
            "Administrator alice logged in to the controller from 192.0.2.3.",
            "%ALM_AUTH_EVENT: Authentication event was raised MESSAGE=pam_unix(sshd:session): "
            "session opened for user alice by (uid=0)",
        ):
            command = "%PARSER-5-CFGLOG_LOGGEDCMD: User:noc logged command:description " + text
            for hint, vendor in (("", "cisco"), ("cisco", "cisco"), ("vsol", "vsol")):
                event = parse(command, hint)
                self.assertEqual((event["vendor"], event["username"], event["kind"]), (vendor, "noc", "change"))

    def test_omada_administrator_login_logout_and_failure(self):
        prefix = "<189>Dec 9 15:30:26 controller "
        for line, kind in (
            ("Administrator alice logged in to the controller from 192.0.2.3.", "login"),
            ("Administrator alice logged out of the controller from 192.0.2.3.", "logout"),
            ("[Failed]Administrator alice failed to log in to the controller from 192.0.2.3.", "login-failed"),
        ):
            for hint in ("omada", "tp-link", ""):
                self.assertEqual(check(prefix + line, hint), ("omada", kind, "alice", "192.0.2.3", ""))

    def test_omada_cloud_and_ipv6(self):
        self.assertEqual(check("Cloud Main-Administrator alice@example.test logged in to the controller from Cloud Access."),
                         ("omada", "login", "alice@example.test", "", "cloud"))
        self.assertEqual(check("Administrator alice logged in to the controller from 2001:db8::1."),
                         ("omada", "login", "alice", "2001:db8::1", ""))

    def test_omada_does_not_misclassify_clients(self):
        for line in ("[Failed]Hotspot operator - failed to log in to the controller from spectra.",
                     "Phone disconnected from network LAN", "Administrator - logged in to the controller from 192.0.2.3.",
                     "Administrator alice logged in to the controller from not-an-ip.",
                     "Administrator alice logged in to the controller"):
            self.assertIsNone(parse(line, "omada"), line)

    def test_dell_os10_tags_and_pam_payload(self):
        prefix = ("<165>1 2026-12-09T12:00:00+00:00 sw dn_alm 764 - - "
                  "Node.1-Unit.1:PRI [event], Dell (OS10) %ALM_AUTH_EVENT: "
                  "Authentication event was raised MESSAGE=")
        self.assertEqual(check(prefix + "pam_unix(sshd:session): session opened for user alice by (uid=0)"),
                         ("dell", "login", "alice", "", "ssh"))
        self.assertEqual(check(prefix + "pam_unix(sshd:session): session closed for user alice", "dell"),
                         ("dell", "logout", "alice", "", "ssh"))
        fail = ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
                "ruser= rhost=2001:db8::2 user=alice")
        self.assertEqual(check(prefix + fail, "dell_os10"), ("dell", "login-failed", "alice", "2001:db8::2", "ssh"))
        self.assertEqual(check(prefix.replace("%ALM_AUTH_EVENT", "%log-notice:ALM_AUTH_EVENT") +
                               "pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)"),
                         ("dell", "login", "alice", "", "ssh"))

    def test_dell_does_not_treat_unrelated_events_as_logins(self):
        prefix = "%ALM_AUTH_EVENT: Authentication event was raised MESSAGE="
        for line in ("pam_unix(cron:session): session opened for user system by (uid=0)",
                     "pam_unix(sshd:auth): authentication failure; ruser=alice rhost=192.0.2.3",
                     "pam_unix(sshd:session): session closed for user",
                     "unrecognized authentication details user=alice"):
            self.assertIsNone(parse(prefix + line, "dell"), line)
        self.assertIsNone(parse("%ALM_ACCNT_EVENT: Accounting event was raised", "dell"))
        self.assertIsNone(parse("%MGMT_CLISH_CMD_AAA_ACCTG: AAA accounting.", "dell"))


if __name__ == "__main__":
    unittest.main()
