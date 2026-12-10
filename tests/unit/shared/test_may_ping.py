"""may_ping: the ping monitor follows the same address rules as SSH (DBMS_ALLOWED_NETWORKS)."""
import ipaddress
import unittest
from unittest import mock

from core import netguard


def networks(*items):
    return mock.patch.object(netguard, "_networks", return_value=[ipaddress.ip_network(i) for i in items])


class MayPingTests(unittest.TestCase):
    def test_without_allow_list_ordinary_addresses_and_names(self):
        with networks():
            for host in ("10.0.0.1", "198.51.100.7", "core-sw1.example.net"):
                self.assertTrue(netguard.may_ping(host), host)

    def test_without_allow_list_special_use_refused(self):
        with networks():
            for host in ("127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "0.0.0.1", "::ffff:127.0.0.1",
                         "64:ff9b::127.0.0.1", "localhost", "sub.localhost", "127.1", "2130706433", "0x7f000001",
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


if __name__ == "__main__":
    unittest.main()
