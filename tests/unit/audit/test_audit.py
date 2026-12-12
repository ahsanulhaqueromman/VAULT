"""Audit trail: the entry rules and the use cases, against an in-memory store (no database)."""
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from application.audit.use_cases import AuditUseCases
from domain.audit import rules

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


class MemoryStore:
    """The AuditStore port in memory: newest entry last in the list, ids from 1."""

    def __init__(self):
        self.rows = []

    def add(self, entry):
        self.rows.append(replace(entry, id=len(self.rows) + 1, ts=getattr(self, "clock", NOW)))

    def _newest_first(self):
        return list(reversed(self.rows))

    def recent(self, limit, exclude_actions):
        return [e for e in self._newest_first() if e.action not in set(exclude_actions)][:limit]

    def last_of(self, username, action):
        return next((e for e in self._newest_first() if e.username == username and e.action == action), None)

    def find(self, actions, account, q, limit):
        rows = [e for e in self._newest_first() if e.action in set(actions)]
        if account:
            rows = [e for e in rows if e.target.lower() == account.lower()]
        if q:
            rows = [e for e in rows if q in e.target or q in (e.remote_addr or "") or q in e.detail]
        return rows[:limit]

    def counts_since(self, hours, actions, distinct_action):
        recent = [e for e in self.rows if e.action in set(actions) and e.ts >= NOW - timedelta(hours=hours)]
        counts = {}
        for e in recent:
            counts[e.action] = counts.get(e.action, 0) + 1
        return counts, len({e.target for e in recent if e.action == distinct_action})


class RuleTests(unittest.TestCase):
    def test_entry_is_one_clean_line_within_the_columns(self):
        e = rules.entry("ahsan\n", "device.add", "core\r\nFAKE LINE", "x" * 5000, remote_addr="10.0.0.5")
        self.assertEqual((e.username, e.target, len(e.detail), e.remote_addr),
                         ("ahsan", "core FAKE LINE", rules.DETAIL_MAX, "10.0.0.5"))
        self.assertNotIn(" ", rules.clean("a b", 10))

    def test_only_a_real_address_is_kept(self):
        for bad in ("", None, "not-an-ip", "10.0.0.5, 1.2.3.4", "x" * 60):
            self.assertIsNone(rules.address(bad), bad)
        self.assertEqual(rules.address(" 2001:db8::1 "), "2001:db8::1")
        self.assertEqual(rules.address("fe80::1%eth0"), "fe80::1")

    def test_read_sizes_are_bounded(self):
        self.assertEqual([rules.bounded(v) for v in (0, -5, 50, 10 ** 9, "x", None)], [1, 1, 50, rules.RECENT_MAX, 1, 1])

    def test_result_label_to_action(self):
        self.assertEqual([rules.signin_action(v) for v in ("Signed in", "Failed", "Signed out", "", "other")],
                         ["login.success", "login.failed", "logout", "", ""])


class UseCaseTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.audit = AuditUseCases(self.store)
        self.audit.record("admin", "login.success", "admin", "Signed in · Chrome", remote_addr="10.0.0.1")
        self.audit.record("admin", "device.add", "core-sw", "Device created")
        self.audit.record("eve", "login.failed", "admin", "Wrong password · curl", remote_addr="10.9.9.9")
        self.audit.record("admin", "backup.download", "core-sw/2026/Nov/30/a.cfg")

    def test_trail_leaves_sign_ins_out_newest_first(self):
        self.assertEqual([e.action for e in self.audit.recent(10)], ["backup.download", "device.add"])
        self.assertEqual(len(self.audit.recent(1)), 1)

    def test_last_signin(self):
        self.assertEqual(self.audit.last_signin("admin").remote_addr, "10.0.0.1")
        self.assertIsNone(self.audit.last_signin("nobody"))

    def test_signin_history_filters_and_labels(self):
        self.assertEqual([label for _, label in self.audit.signin_history()], ["Failed", "Signed in"])
        self.assertEqual([label for _, label in self.audit.signin_history(result="Failed")], ["Failed"])
        self.assertEqual([e.remote_addr for e, _ in self.audit.signin_history(q="10.9")], ["10.9.9.9"])
        self.assertEqual(len(self.audit.signin_history(account="ADMIN")), 2)

    def test_signin_summary(self):
        self.assertEqual(self.audit.signin_summary(), {"signins_24h": 1, "failed_24h": 1, "accounts_24h": 1})


if __name__ == "__main__":
    unittest.main()
