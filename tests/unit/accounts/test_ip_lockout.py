"""Sign-in lockout per address: 4 wrong passwords block that address for 5 minutes; the real visitor
address comes from the local nginx, never from a header a remote client typed."""
import unittest

from domain.accounts import rules
from presentation.shared.client_ip import client_ip


class Request:
    def __init__(self, remote, forwarded=None):
        self.META = {"REMOTE_ADDR": remote}
        if forwarded is not None:
            self.META["HTTP_X_FORWARDED_FOR"] = forwarded


class ClientIpTests(unittest.TestCase):
    def test_local_nginx_passes_the_visitor(self):
        self.assertEqual(client_ip(Request("127.0.0.1", "203.0.113.9")), "203.0.113.9")
        self.assertEqual(client_ip(Request("::1", "198.51.100.1, 203.0.113.9")), "203.0.113.9")

    def test_a_remote_client_cannot_fake_its_address(self):
        self.assertEqual(client_ip(Request("203.0.113.9", "10.0.0.1")), "203.0.113.9")

    def test_no_or_bad_header_keeps_the_connection_address(self):
        self.assertEqual(client_ip(Request("127.0.0.1")), "127.0.0.1")
        self.assertEqual(client_ip(Request("127.0.0.1", "not-an-ip")), "127.0.0.1")
        self.assertEqual(client_ip(Request("fe80::1%eth0")), "fe80::1")
        self.assertEqual(client_ip(Request("::ffff:127.0.0.1", "203.0.113.9")), "203.0.113.9")
        self.assertEqual(client_ip(Request("::ffff:203.0.113.9", "10.0.0.1")), "203.0.113.9")


class LockoutRuleTests(unittest.TestCase):
    def test_four_wrong_passwords_block_an_address_for_five_minutes(self):
        self.assertEqual((rules.MAX_FAILS_PER_IP, rules.LOCK_SECONDS), (4, 300))

    def test_only_real_visitor_addresses_are_blocked(self):
        self.assertTrue(rules.address_can_be_blocked("203.0.113.9"))
        self.assertTrue(rules.address_can_be_blocked("2001:db8::1"))
        for address in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "", "junk"):
            self.assertFalse(rules.address_can_be_blocked(address))
