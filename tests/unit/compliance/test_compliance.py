import unittest
from dataclasses import replace
from datetime import datetime

from application.compliance.use_cases import ComplianceUseCases
from domain.compliance import rules as policy
from domain.compliance.entities import ABSENT, PRESENT
from domain.shared.actor import Actor
from domain.shared.errors import NotFound, ValidationError

CFG_V1 = "hostname r1\nservice password-encryption\nline vty 0 4\n transport input ssh\nsnmp-server community S3cret RO\n"
CFG_V2 = CFG_V1.replace("transport input ssh", "transport input ssh telnet") + "ip http server\n"


class Rules:
    def __init__(self):
        self.items, self.next = {}, 1

    def all(self):
        return list(self.items.values())

    def get(self, i):
        return self.items.get(i)

    def save(self, rule):
        if rule.id is None:
            rule = replace(rule, id=self.next)
            self.next += 1
        self.items[rule.id] = rule
        return rule

    def delete(self, i):
        self.items.pop(i)

    def names(self):
        return {r.name for r in self.items.values()}


class Store(dict):
    def save(self, item):
        self[item.device_id] = item

    def all(self):
        return list(self.values())

    def delete(self, i):
        self.pop(i, None)


class Configs:
    def __init__(self):
        self.files = {1: {"r1_1.txt": CFG_V1}}

    def devices(self):
        return [(1, "r1", "10.0.0.1", "cisco_ios"), (2, "r2", "10.0.0.2", "huawei")]

    def device(self, i):
        return next((d for d in self.devices() if d[0] == i), None)

    def latest(self, i):
        files = self.files.get(i)
        if not files:
            return None
        name = sorted(files)[-1]
        return name, files[name]

    def version(self, i, name):
        try:
            return self.files[i][name]
        except KeyError:
            raise NotFound("Not found")

    def normalize(self, text):
        return text


class Clock:
    def now(self):
        return datetime(2026, 11, 29, 10, 0)


ADMIN = Actor(1, "admin", is_admin=True)
OPER = Actor(2, "oper")


class RuleValidationTests(unittest.TestCase):
    def test_valid_rule(self):
        rule = policy.validate_rule({"name": "No telnet", "pattern": r"telnet", "kind": "absent",
                                     "severity": "critical", "device_types": "cisco_ios, huawei"})
        self.assertEqual(rule.device_types, ("cisco_ios", "huawei"))

    def test_rejects_bad_input(self):
        for payload in ({"name": "", "pattern": "x"}, {"name": "a", "pattern": "("},
                        {"name": "a", "pattern": "(a+)+$"}, {"name": "a", "pattern": "x", "kind": "maybe"},
                        {"name": "a", "pattern": "x", "severity": "huge"},
                        {"name": "a", "pattern": "x", "device_types": ["Cisco IOS!"]}):
            with self.assertRaises(ValidationError, msg=payload):
                policy.validate_rule(payload)

    def test_recommended_rules_are_valid(self):
        for rule in policy.recommended_rules():
            policy.validate_rule(vars(rule))

    def test_evaluate(self):
        rules = [policy.validate_rule({"name": "enc", "pattern": "^service password-encryption", "kind": PRESENT}),
                 policy.validate_rule({"name": "telnet", "pattern": r"transport input .*\btelnet", "kind": ABSENT}),
                 policy.validate_rule({"name": "huawei only", "pattern": "x", "device_types": ["huawei"]})]
        ok = policy.evaluate(rules, "cisco_ios", CFG_V1)
        self.assertEqual([f.passed for f in ok], [True, True])
        bad = policy.evaluate(rules, "cisco_ios", CFG_V2)
        self.assertFalse(bad[1].passed)
        self.assertEqual(bad[1].evidence, "transport input ssh telnet")

    def test_drift_ignores_moved_lines(self):
        d = policy.drift("a", "x\ny\nz", "b", "z\nx\ny")
        self.assertFalse(d.drifted)
        d = policy.drift("a", "x\ny", "b", "x\nw")
        self.assertEqual((d.added, d.removed), (("w",), ("y",)))


class UseCaseTests(unittest.TestCase):
    def setUp(self):
        self.configs, self.results, self.baselines = Configs(), Store(), Store()
        self.uc = ComplianceUseCases(Rules(), self.results, self.baselines, self.configs, Clock())
        self.assertEqual(self.uc.add_recommended(), len(policy.RECOMMENDED))
        self.assertEqual(self.uc.add_recommended(), 0)

    def test_check_and_overview(self):
        self.assertEqual(self.uc.check_all(), 1)                 # r2 has no saved configuration
        view = self.uc.overview(ADMIN)
        self.assertEqual(view["totals"]["unchecked"], 1)
        self.configs.files[1]["r1_2.txt"] = CFG_V2
        self.uc.check_device(1)
        row = self.uc.overview(OPER)["devices"][0]
        self.assertEqual(row["status"], "critical")
        self.assertIn("SSH only on VTY lines (no Telnet)", [f["rule"] for f in row["failed"]])

    def test_evidence_is_masked_for_operators(self):
        self.uc.add_rule({"name": "community", "pattern": "snmp-server community", "kind": "absent"})
        self.uc.check_device(1)
        ev = lambda actor: [f["evidence"] for f in self.uc.overview(actor)["devices"][0]["failed"] if f["rule"] == "community"][0]
        self.assertIn("S3cret", ev(ADMIN))
        self.assertNotIn("S3cret", ev(OPER))

    def test_baseline_and_drift(self):
        self.uc.approve_baseline(1, None, ADMIN, "after audit")
        self.assertFalse(self.uc.drift(1, ADMIN)["drifted"])
        self.configs.files[1]["r1_2.txt"] = CFG_V2
        result = self.uc.check_device(1)
        self.assertTrue(result.drifted)
        self.assertEqual(self.uc.problems(), (1, 1))
        d = self.uc.drift(1, OPER)
        self.assertIn("ip http server", d["added"])
        self.uc.clear_baseline(1)
        with self.assertRaises(NotFound):
            self.uc.drift(1, ADMIN)

    def test_baseline_needs_existing_version(self):
        with self.assertRaises(NotFound):
            self.uc.approve_baseline(1, "missing.txt", ADMIN)
        with self.assertRaises(ValidationError):
            self.uc.approve_baseline(2, None, ADMIN)

    def test_duplicate_rule_names(self):
        with self.assertRaises(ValidationError):
            self.uc.add_rule({"name": "NTP server configured", "pattern": "ntp"})


if __name__ == "__main__":
    unittest.main()
