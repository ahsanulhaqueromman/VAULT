"""may_ping: the ping monitor follows the same address rules as SSH (DBMS_ALLOWED_NETWORKS)."""
import ipaddress
import unittest
from unittest import mock

from core import netguard


def networks(*items):
    return mock.patch.object(netguard, "_networks", return_value=netguard._parse_networks(items))


class MayPingTests(unittest.TestCase):
    def test_exact_addresses_and_ranges_follow_the_current_policy(self):
        entries = ("10.20.30.1/32", "2001:db8::1/128", "10.1.0.0/16")
        self.assertIs(netguard._parse_networks(entries), netguard._parse_networks(entries))
        with networks(*entries):
            for host in ("10.20.30.1", "2001:db8::1", "10.1.2.3"):
                self.assertEqual(netguard.resolve_ping_target(host), host)
            for host in ("10.20.30.2", "2001:db8::2", "10.2.2.3"):
                self.assertIsNone(netguard.resolve_allowed_host(host))
        with networks("10.20.30.2/32"):
            self.assertIsNone(netguard.resolve_allowed_host("10.20.30.1"))
        with self.assertRaises(ValueError):
            netguard._parse_networks((*entries, "bad"))

    def test_without_allow_list_ordinary_addresses_and_names(self):
        with networks():
            for host in ("10.0.0.1", "198.51.100.7", "core-sw1.example.net"):
                self.assertTrue(netguard.may_ping(host), host)

    def test_without_allow_list_special_use_refused(self):
        with networks():
            for host in ("127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "0.0.0.1", "::ffff:127.0.0.1",
                         "64:ff9b::127.0.0.1", "localhost", "sub.localhost", "127.1", "2130706433", "0x7f000001",
                         "127.0.0.1.", "169.254.169.254.", "2130706433.", "ip6-localhost", "localhost.localdomain",
                         "-c9", ""):
                self.assertFalse(netguard.may_ping(host), host)

    def test_without_allow_list_names_are_not_looked_up(self):
        with networks(), mock.patch.object(netguard.socket, "getaddrinfo") as lookup:
            self.assertTrue(netguard.may_ping("sw1.example.net"))
        lookup.assert_not_called()

    def test_allow_list_applies(self):
        with networks("10.0.0.0/8"):
            self.assertTrue(netguard.may_ping("10.20.30.40"))
            self.assertFalse(netguard.may_ping("198.51.100.7"))

    def test_broken_allow_list_refuses_everything(self):
        with mock.patch.object(netguard, "_networks", side_effect=ValueError("bad")):
            self.assertFalse(netguard.may_ping("10.0.0.1"))

    def test_ipv6_transition_addresses_cannot_bypass_ipv4_allow_list(self):
        with networks("10.0.0.0/8"):
            for host in (
                "2002:0a00:0001::1",
                "64:ff9b::10.0.0.1",
                "2001:0000:0a00:0001:0000:0000:f5ff:fffe",
            ):
                self.assertIsNone(netguard.resolve_allowed_host(host), host)
            self.assertEqual(netguard.resolve_allowed_host("::ffff:10.0.0.1"), "10.0.0.1")

    def test_explicit_nat64_allow_list_allows_valid_and_blocks_loopback(self):
        with networks("64:ff9b::/96"):
            self.assertEqual(netguard.resolve_allowed_host("64:ff9b::10.0.0.1"), "64:ff9b::a00:1")
            self.assertIsNone(netguard.resolve_allowed_host("64:ff9b::127.0.0.1"))

    def test_resolve_ping_target_pins_when_allow_list_set_and_skips_dns_without(self):
        with networks("10.0.0.0/8"), mock.patch.object(
            netguard, "_resolve", return_value=[ipaddress.ip_address("10.0.0.5")]
        ):
            self.assertEqual(netguard.resolve_ping_target("sw1.example.net"), "10.0.0.5")
        with networks(), mock.patch.object(netguard.socket, "getaddrinfo") as lookup:
            self.assertEqual(netguard.resolve_ping_target("sw1.example.net"), "sw1.example.net")
        lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
