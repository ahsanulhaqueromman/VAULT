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
    def __init__(self, configs=CONFIGS, older=None):
        self.configs, self.older, self.masked, self.read = configs, older or {}, None, []

    def all_configs(self, masked=False, skip=()):
        """Like the selector: device by device, newest first; a device in `skip` is not read further."""
        self.masked = masked
        for name in sorted(set(self.configs) | set(self.older)):
            versions = ([("2026/Nov/30", self.configs[name])] if name in self.configs else []) + self.older.get(name, [])
            for i, (day, text) in enumerate(versions):
                if name in skip:
                    break
                self.read.append((name, day))
                yield name, {"file": f"{day}/{name}.txt", "time": "2026-11-30 02:00:00", "newest": i == 0}, text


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
        self.assertEqual((out["searched"], out["matched"], out["in_newest"], out["lines"], out["more"],
                          out["partial"]), (3, 2, 2, 31, 0, False))
        self.assertEqual([(r["device"], r["count"], len(r["lines"])) for r in out["rows"]],
                         [("core-r1", 1, 1), ("lab-sw3", 30, config_search.LINES_PER_DEVICE)])
        self.assertEqual(out["rows"][0]["lines"][0], {"n": 4, "text": "ntp server 192.0.2.10"})
        self.assertEqual(out["rows"][0]["file"], "2026/Nov/30/core-r1.txt")

    def test_newest_first_then_the_newest_older_version(self):
        older = {"core-r1": [("2026/Oct/01", "logging host 192.0.2.5\n"), ("2026/Sep/01", "logging host 192.0.2.9\n")],
                 "edge-sw2": [("2026/Nov/01", "hostname edge-sw2\n"), ("2026/Oct/01", "logging host 192.0.2.5\n")]}
        configs = dict(CONFIGS, **{"lab-sw3": CONFIGS["lab-sw3"] + "\nlogging host 192.0.2.5\n"})
        q = Queries(configs, older)
        out = make(q).search_configs("logging host", masked=False)
        self.assertEqual((out["searched"], out["matched"], out["in_newest"], out["versions"]), (3, 3, 1, 6))
        # matches in the newest configuration first; the others show the newest OLDER version that has it
        self.assertEqual([(r["device"], r["file"], r["newest"]) for r in out["rows"]],
                         [("lab-sw3", "2026/Nov/30/lab-sw3.txt", True),
                          ("core-r1", "2026/Oct/01/core-r1.txt", False),
                          ("edge-sw2", "2026/Oct/01/edge-sw2.txt", False)])
        self.assertNotIn(("core-r1", "2026/Sep/01"), q.read)         # stopped at the first match

    def test_newest_wins_when_both_have_it(self):
        q = Queries(older={"core-r1": [("2026/Oct/01", "ntp server 192.0.2.99\n")]})
        out = make(q).search_configs('"ntp server"', masked=False)
        self.assertEqual([(r["device"], r["file"]) for r in out["rows"] if r["device"] == "core-r1"],
                         [("core-r1", "2026/Nov/30/core-r1.txt")])
        self.assertNotIn(("core-r1", "2026/Oct/01"), q.read)

    def test_no_match_and_too_short(self):
        out = make().search_configs("bgp 65000", masked=False)
        self.assertEqual((out["searched"], out["versions"], out["matched"], out["rows"]), (3, 3, 0, []))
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

    def test_newest_matches_keep_priority_when_many_older_matches_precede_them(self):
        configs = {f"a-old-{i:03d}": "hostname sw\n" for i in range(config_search.MAX_DEVICES + 5)}
        older = {f"a-old-{i:03d}": [("2026/Oct/01", "ntp server 1.2.3.4\n")]
                 for i in range(config_search.MAX_DEVICES + 5)}
        configs["z-new"] = "ntp server 1.2.3.4\n"
        out = make(Queries(configs, older)).search_configs("ntp server", masked=False)
        self.assertEqual(len(out["rows"]), config_search.MAX_DEVICES)
        self.assertEqual(out["rows"][0]["device"], "z-new")
        self.assertTrue(out["rows"][0]["newest"])


if __name__ == "__main__":
    unittest.main()
