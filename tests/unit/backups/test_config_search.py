"""Config search: the search rules and the use case, with an in-memory list of configurations (no files)."""
import unittest
from unittest import mock

from application.backups.use_cases import BackupUseCases
from domain.backups import config_search
from domain.shared.errors import ValidationError

CONFIGS = {
    "core-r1": "hostname core-r1\nsnmp-server community Pub1ic RO\nip route 10.20.0.0 255.255.0.0 192.0.2.1\n"
               "ntp server 192.0.2.10\n",
    "edge-sw2": "sysname edge-sw2\nsnmp-agent community read cipher %^%#abc\nntp-service unicast-server 192.0.2.10\n",
    "lab-sw3": "hostname lab-sw3\n" + "\n".join(f"interface Gi0/{i}\n description NTP server link" for i in range(30)),
}


class Queries:
    def __init__(self, configs=CONFIGS):
        self.configs, self.masked = configs, None

    def latest_configs(self, masked=False):
        self.masked = masked
        for name, text in self.configs.items():
            yield name, {"file": f"2026/Nov/30/{name}.txt", "time": "2026-11-30 02:00:00"}, text


def make(queries=None):
    return BackupUseCases(queries or Queries(), None, None, None, None, None, None, clock=None)


class RuleTests(unittest.TestCase):
    def test_terms(self):
        self.assertEqual(config_search.terms("  IP  Route 10.20 "), ["ip", "route", "10.20"])
        self.assertEqual(config_search.terms('"ntp   server" ntp server'), ["ntp server", "ntp", "server"])
        for bad in ("", " a ", '""', "x" * 201):
            with self.assertRaises(ValidationError):
                config_search.terms(bad)

    def test_find_lines_needs_every_piece_on_one_line(self):
        count, shown = config_search.find_lines(CONFIGS["core-r1"], ["community", "snmp"])
        self.assertEqual((count, shown), (1, [(2, "snmp-server community Pub1ic RO")]))
        self.assertEqual(config_search.find_lines(CONFIGS["core-r1"], ["snmp", "192.0.2.10"])[0], 0)

    def test_find_lines_keeps_the_first_lines_and_counts_all(self):
        count, shown = config_search.find_lines(CONFIGS["lab-sw3"], ["ntp server"], keep=5)
        self.assertEqual((count, len(shown), shown[0][0]), (30, 5, 3))
        long_line = config_search.find_lines("x" * 500 + " ntp", ["ntp"])[1][0][1]
        self.assertEqual(len(long_line), config_search.LINE_CHARS + 1)


class UseCaseTests(unittest.TestCase):
    def test_search(self):
        q = Queries()
        out = make(q).search_configs('"ntp server"', masked=True)
        self.assertTrue(q.masked)
        self.assertEqual((out["searched"], out["matched"], out["lines"], out["more"], out["partial"]),
                         (3, 2, 31, 0, False))
        self.assertEqual([(r["device"], r["count"], len(r["lines"])) for r in out["rows"]],
                         [("core-r1", 1, 1), ("lab-sw3", 30, config_search.LINES_PER_DEVICE)])
        self.assertEqual(out["rows"][0]["lines"][0], {"n": 4, "text": "ntp server 192.0.2.10"})
        self.assertEqual(out["rows"][0]["file"], "2026/Nov/30/core-r1.txt")

    def test_no_match_and_too_short(self):
        out = make().search_configs("bgp 65000", masked=False)
        self.assertEqual((out["searched"], out["matched"], out["rows"]), (3, 0, []))
        with self.assertRaises(ValidationError):
            make().search_configs("x", masked=False)

    def test_many_devices_are_counted_but_not_all_listed(self):
        many = {f"sw{i}": "logging host 192.0.2.5" for i in range(config_search.MAX_DEVICES + 4)}
        out = make(Queries(many)).search_configs("logging host", masked=False)
        self.assertEqual((out["matched"], len(out["rows"]), out["more"]), (config_search.MAX_DEVICES + 4,
                                                                         config_search.MAX_DEVICES, 4))

    def test_stops_after_the_time_limit(self):
        ticks = iter([0, 1, 2, 99, 99])
        with mock.patch("application.backups.use_cases.time.monotonic", lambda: next(ticks)):
            out = make().search_configs("hostname", masked=False, seconds=20)
        self.assertEqual((out["searched"], out["partial"]), (2, True))


if __name__ == "__main__":
    unittest.main()
