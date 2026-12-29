import unittest

from domain.shared.errors import ValidationError
from domain.snmp.ip_query import parse_address_query


class AddressQueryTests(unittest.TestCase):
    def test_compressed_address_and_partial_groups_are_distinct(self):
        self.assertEqual(str(parse_address_query("2001:0db8::").address), "2001:db8::")
        self.assertEqual(str(parse_address_query("2001:db8:").network), "2001:db8::/32")
        self.assertEqual(str(parse_address_query("::/0").network), "::/0")

    def test_octet_matching_and_cidr(self):
        self.assertEqual(str(parse_address_query("10.20").network), "10.20.0.0/16")
        self.assertEqual(parse_address_query("10.20").suffix, (10, 20))
        self.assertIsNone(parse_address_query(".10.20").network)
        self.assertFalse(parse_address_query("10.20.").suffix)
        query = parse_address_query("192.0.2.9/24")
        self.assertEqual(query.text, "192.0.2.9/24")
        self.assertEqual(str(query.network), "192.0.2.0/24")

    def test_invalid_queries_cannot_match_all_devices(self):
        for text in (None, "", ".", ".1", ".1.2.", "10.01", "256.0", "fe80::1%2", "2001:db8::/129", "a"*81):
            with self.subTest(text=text), self.assertRaises(ValidationError):
                parse_address_query(text)
