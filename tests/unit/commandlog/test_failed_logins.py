"""Session Log: a refused login - every vendor - is a failed login and never a session."""
import unittest
from datetime import datetime, timedelta, timezone

from domain.commandlog.sessions import assemble
from domain.commandlog.syslog_parsers import parse

NOW = datetime(2026, 12, 9, 9, 31, tzinfo=timezone.utc)


def kind_user_ip(message, vendor):
    e = parse(message, vendor)
    return e and (e["kind"], e["username"], e["source_ip"])


def sessions_of(messages, vendor):
    """[(seconds before NOW, syslog line)] -> sessions built from them."""
    events = []
    for i, (ago, message) in enumerate(messages):
        e = parse(message, vendor)
        if e:
            events.append({**e, "id": i + 1, "ts": NOW - timedelta(seconds=ago), "device_ip": "10.252.0.150"})
    return assemble(events, NOW - timedelta(hours=24), NOW)


class FailedLoginParserTests(unittest.TestCase):
    def test_huawei(self):
        self.assertEqual(kind_user_ip(
            '<189>Dec 09 2026 15:30:26 Huawei %%01SHELL/5/CMDRECORD(s)[3]:Recorded command information. '
            '(Task=VT1, Ip=192.168.99.132, VpnName=, User=ayesha, AuthenticationMethod="RADIUS", '
            'Command="log on fail", Result=Fail)', "huawei"), ("login-failed", "ayesha", "192.168.99.132"))
        self.assertEqual(kind_user_ip(
            "<189>Dec 09 2026 15:30:26 Huawei %%01SSH/5/SSH_USER_LOGIN_FAIL(l)[4]:The SSH user failed to login. "
            "(UserName=ayesha, IPAddress=192.168.99.132, VpnName=)", "huawei"),
            ("login-failed", "ayesha", "192.168.99.132"))

    def test_cisco(self):
        self.assertEqual(kind_user_ip(
            "<189>812: R1: *Dec  9 15:30:26.080 BST: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: ayesha] "
            "[Source: 192.168.99.132] [localport: 22] [Reason: Login Authentication Failed] at 15:30:26", "cisco"),
            ("login-failed", "ayesha", "192.168.99.132"))
        self.assertEqual(kind_user_ip(
            "<189>813: R1: *Dec  9 15:30:26.080 BST: %SSH-5-SSH2_USERAUTH: User 'ayesha' authentication for SSH2 "
            "Session from 192.168.99.132 (tty = 0) using crypto cipher 'aes128-ctr', hmac 'hmac-sha1' Failed",
            "cisco"), ("login-failed", "ayesha", "192.168.99.132"))
        self.assertIsNone(parse(
            "<189>813: R1: *Dec  9 15:30:26.080 BST: %SSH-5-SSH2_USERAUTH: User 'ayesha' authentication for SSH2 "
            "Session from 192.168.99.132 (tty = 0) using crypto cipher 'aes128-ctr', hmac 'hmac-sha1' Succeeded",
            "cisco"))

    def test_juniper(self):
        self.assertEqual(kind_user_ip(
            "<38>Dec  9 15:30:26 mx1 sshd[2210]: SSHD_LOGIN_FAILED: Login failed for user 'ayesha' from host "
            "'192.168.99.132'", "juniper"), ("login-failed", "ayesha", "192.168.99.132"))
        self.assertEqual(kind_user_ip(
            "<38>Dec  9 15:30:26 mx1 login[2210]: LOGIN_FAILED: Login failed for user ayesha from host "
            "192.168.99.132", "juniper"), ("login-failed", "ayesha", "192.168.99.132"))

    def test_mikrotik_and_fortinet(self):
        self.assertEqual(kind_user_ip(
            "<30>Dec  9 15:30:26 MikroTik system,error,critical login failure for user ayesha from 192.168.99.132 "
            "via ssh", "mikrotik"), ("login-failed", "ayesha", "192.168.99.132"))
        self.assertEqual(kind_user_ip(
            '<189>date=2026-12-09 time=15:30:26 devname="FGT-01" logid="0100032002" type="event" '
            'subtype="system" user="ayesha" ui="ssh(192.168.99.132)" action="login" status="failed" '
            'msg="Administrator ayesha login failed"', "fortinet"), ("login-failed", "ayesha", "192.168.99.132"))


class RefusedLoginMakesNoSessionTests(unittest.TestCase):
    def test_huawei_log_on_fail(self):
        out, totals = sessions_of([(30, '<189>Dec 09 2026 15:30:26 Huawei %%01SHELL/5/CMDRECORD(s)[3]:Recorded '
                                        'command information. (Task=VT1, Ip=192.168.99.132, VpnName=, User=ayesha, '
                                        'AuthenticationMethod="RADIUS", Command="log on fail", Result=Fail)')],
                                  "huawei")
        self.assertEqual((out, totals["active"]), ([], 0))

    def test_cisco_refused_ssh_then_its_close(self):
        out, _ = sessions_of([
            (30, "<189>813: R1: *Dec  9 15:30:26.080 BST: %SSH-5-SSH2_USERAUTH: User 'ayesha' authentication for "
                 "SSH2 Session from 192.168.99.132 (tty = 0) using crypto cipher 'aes128-ctr', hmac 'hmac-sha1' "
                 "Failed"),
            (29, "<189>814: R1: *Dec  9 15:30:27.080 BST: %SSH-5-SSH2_CLOSE: SSH2 Session from 192.168.99.132 "
                 "(tty = 0) for user 'ayesha' using crypto cipher 'aes128-ctr', hmac 'hmac-sha1' closed")], "cisco")
        self.assertEqual(out, [])

    def test_a_real_logout_long_after_a_failure_still_counts(self):
        out, _ = sessions_of([
            (900, "<189>813: R1: *Dec  9 15:16:00.080 BST: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: ahsan] "
                  "[Source: 192.168.99.132] [localport: 22] at 15:16:00"),
            (600, "<189>814: R1: *Dec  9 15:21:00.080 BST: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: ahsan] "
                  "[Source: 192.168.99.132] [localport: 22] at 15:21:00"),
            (60, "<189>815: R1: *Dec  9 15:30:00.080 BST: %SSH-5-SSH2_CLOSE: SSH2 Session from 192.168.99.132 "
                 "(tty = 0) for user 'ahsan' using crypto cipher 'aes128-ctr', hmac 'hmac-sha1' closed")], "cisco")
        self.assertEqual([s["status"] for s in out], ["closed"])


if __name__ == "__main__":
    unittest.main()
