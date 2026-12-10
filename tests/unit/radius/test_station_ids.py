"""Authentication Audit: station ids that rlm_sql stored as "=XX" escapes of binary bytes are not shown."""
import unittest

from domain.radius.rules import STATION_MAX, readable_station


class ReadableStationTests(unittest.TestCase):
    def test_binary_filler_from_huawei_is_dropped(self):
        self.assertEqual(readable_station("=FF" * 60), "")
        self.assertEqual(readable_station("=00=1A=2B=FF"), "")

    def test_text_values_stay(self):
        for value in ("10.0.0.5", "2001:db8::5", "00-1A-2B-3C-4D-5E", "vty0", "async"):
            self.assertEqual(readable_station(value), value)

    def test_escaped_printable_characters_are_undone(self):
        self.assertEqual(readable_station("tty=2F1"), "tty/1")

    def test_empty_and_long(self):
        self.assertEqual(readable_station(None), "")
        self.assertEqual(len(readable_station("x" * 500)), STATION_MAX)


if __name__ == "__main__":
    unittest.main()
