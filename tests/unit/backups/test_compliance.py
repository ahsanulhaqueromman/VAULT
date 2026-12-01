"""Compliance: the rule checks and the use cases, with in-memory rules and configurations (no database, no files)."""
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from application.backups.compliance import ComplianceUseCases
from domain.backups import compliance
from domain.shared.errors import NotFound, ValidationError

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone(timedelta(hours=6)))
CISCO = ("hostname core-r1\nservice password-encryption\nno ip http server\nsnmp-server community public RO\n"
         "line vty 0 4\n transport input ssh\n")
CISCO_BAD = "hostname edge-r2\nip http server\nline vty 0 4\n transport input telnet ssh\n"
HUAWEI = "sysname agg-sw1\ntelnet server enable\ninfo-center loghost 192.0.2.5\n"


class Store:
    def __init__(self, rules=()):
        self.rows, self.next = {}, 1
        for r in rules:
            self.create(compliance.clean_rule(r), "admin")

    def all(self):
        return sorted(self.rows.values(), key=lambda r: (r["name"], r["id"]))

    def get(self, rule_id):
        return self.rows.get(rule_id)

    def create(self, rule, username):
        row = {**rule, "id": self.next, "updated_at": NOW, "updated_by": username}
        self.rows[self.next] = row
        self.next += 1
        return row

    def update(self, rule_id, rule, username):
        self.rows[rule_id].update(rule, updated_by=username)
        return self.rows[rule_id]

    def delete(self, rule_id):
        del self.rows[rule_id]


class Configs:
    def __init__(self, configs):
        self.configs, self.masked = configs, None

    def latest_configs(self, masked=False):
        self.masked = masked
        for name, text in self.configs.items():
            yield name, {"file": f"{name}.txt", "time": "2026-12-01 02:00:00"}, text


def rule(name, kind, text, applies_if="", enabled=True):
    return {"name": name, "kind": kind, "text": text, "applies_if": applies_if, "enabled": enabled}


def make(rules=(), configs=None):
    return ComplianceUseCases(Store(rules), Configs(configs or {"core-r1": CISCO, "edge-r2": CISCO_BAD,
                                                               "agg-sw1": HUAWEI}), clock=lambda: NOW)


class RuleTests(unittest.TestCase):
    def test_start_of_line(self):
        pat = compliance.pattern("^ip http server")
        self.assertFalse(compliance.line_matches("no ip http server", pat))
        self.assertTrue(compliance.line_matches("  IP HTTP SERVER", pat))
        self.assertTrue(compliance.line_matches("no ip http server", compliance.pattern("ip http server")))

    def test_check(self):
        lines = CISCO_BAD.splitlines()
        http = compliance.compile_rule(rule("x", "must_not", "^ip http server", "^hostname"))
        self.assertEqual(compliance.check(http, lines), (False, [(2, "ip http server")]))
        self.assertEqual(compliance.check(http, CISCO.splitlines()), (True, []))
        self.assertIsNone(compliance.check(http, HUAWEI.splitlines()))          # not a Cisco configuration
        telnet = compliance.compile_rule(rule("y", "must_not", '^"transport input" telnet', "^line vty"))
        self.assertEqual(compliance.check(telnet, lines), (False, [(4, " transport input telnet ssh")]))
        self.assertEqual(compliance.check(telnet, CISCO.splitlines()), (True, []))
        must = compliance.compile_rule(rule("z", "must", "^service password-encryption"))
        self.assertEqual(compliance.check(must, lines), (False, []))             # missing line: no evidence

    def test_clean_rule_names_the_bad_field(self):
        cases = [({}, "name"), (rule("n", "maybe", "abc"), "kind"), (rule("n", "must", "^"), "text"),
                 (rule("n", "must", "abc", "x"), "applies_if"), (rule("n" * 81, "must", "abc"), "name")]
        for payload, field in cases:
            with self.assertRaises(ValidationError) as ctx:
                compliance.clean_rule(payload)
            self.assertEqual(ctx.exception.field, field)
        self.assertEqual(compliance.clean_rule(rule("  A   b ", "must", " ^ntp   server ")),
                         {"name": "A b", "kind": "must", "text": "^ntp server", "applies_if": "", "enabled": True})

    def test_every_example_is_a_valid_rule(self):
        for example in compliance.EXAMPLES:
            compliance.clean_rule(example)


class UseCaseTests(unittest.TestCase):
    def test_check_every_device(self):
        uc = make([rule("HTTP off", "must_not", "^ip http server", "^hostname"),
                   rule("No public", "must_not", '"community public"'),
                   rule("Huawei telnet off", "must_not", "^telnet server enable", "^sysname"),
                   rule("Off rule", "must", "^banner", enabled=False)])
        out = uc.check(masked=True)
        self.assertFalse(uc.queries.masked)                     # the check always reads the real configuration
        by = {r["name"]: r for r in out["rules"]}
        self.assertEqual((by["HTTP off"]["applies"], by["HTTP off"]["failed"]), (2, 1))
        self.assertEqual(by["No public"]["failing"][0]["lines"], [{"n": 4, "text": "snmp-server community <hidden> RO"}])
        self.assertEqual((by["Off rule"]["applies"], by["Huawei telnet off"]["failed"]), (0, 1))
        self.assertEqual((out["devices"], out["compliant"], out["failing_devices"]), (3, 0, 3))
        self.assertEqual((out["passed"], out["failed"], out["score"]), (3, 3, 50))
        self.assertEqual(make([rule("No public", "must_not", '"community public"')]).check(False)["rules"][0]
                         ["failing"][0]["lines"][0]["text"], "snmp-server community public RO")

    def test_no_rules_reads_no_configuration(self):
        uc = make()
        out = uc.check(masked=False)
        self.assertIsNone(uc.queries.masked)
        self.assertEqual((out["devices"], out["score"], out["rules"]), (0, None, []))

    def test_stops_after_the_time_limit(self):
        ticks = iter([0, 1, 99, 99])
        with mock.patch("application.backups.compliance.time.monotonic", lambda: next(ticks)):
            out = make([rule("r", "must", "^hostname")]).check(False, seconds=30)
        self.assertEqual((out["devices"], out["partial"]), (1, True))

    def test_rules_and_examples(self):
        uc = make()
        added = uc.add(rule("NTP", "must", "^ntp server"), "admin")
        self.assertEqual(uc.update(added["id"], {**added, "enabled": False}, "boss")["enabled"], False)
        first = uc.examples()[0]
        self.assertEqual(uc.add_example(first["index"], "admin")["name"], first["name"])
        self.assertIsNone(uc.add_example(first["index"], "admin"))           # already there
        self.assertEqual(len(uc.examples()), len(compliance.EXAMPLES) - 1)
        self.assertEqual(uc.delete(added["id"])["name"], "NTP")
        for call in (lambda: uc.delete(99), lambda: uc.update(99, rule("a", "must", "abc"), "x"),
                     lambda: uc.add_example(99, "x")):
            with self.assertRaises(NotFound):
                call()


if __name__ == "__main__":
    unittest.main()
