"""Scheduler capacity controls; no real SNMP network traffic."""
from django.test import SimpleTestCase, TransactionTestCase
from infrastructure.snmp.services import _bounded_batch, _scheduler_lease


class BatchSelectionTests(SimpleTestCase):
    def test_large_fleet_bounded_batch_reserves_claim_without_duplicates(self):
        due = list(range(1, 30001))
        claim = [5, 6, 20000, 40000, 40001, 40001]
        cooling = {1, 6}
        ordered, remaining = _bounded_batch(due, claim, cooling, 256)
        self.assertEqual(len(ordered), 256)
        self.assertEqual(len(set(ordered)), 256)
        self.assertEqual(ordered[:4], [2, 3, 4, 5])
        self.assertEqual(ordered[-3:], [20000, 40000, 40001])
        self.assertNotIn(1, ordered)
        self.assertNotIn(6, ordered)
        self.assertEqual(remaining, 30000 - 2 - 254)

    def test_full_refresh_claim_does_not_drop_members(self):
        due = list(range(1, 1000))
        claims = list(range(700, 764))
        ordered, remaining = _bounded_batch(due, claims, set(), 64)
        self.assertEqual(ordered, claims)
        self.assertEqual(remaining, len(due) - 64)

    def test_cooling_devices_never_consume_slots(self):
        self.assertEqual(_bounded_batch([1, 2, 3], [2, 4], {1, 2}, 64),
                         ([3, 4], 0))


class SharedLeaseTests(TransactionTestCase):
    def test_independent_database_sessions_cannot_run_two_fleet_schedulers(self):
        with _scheduler_lease() as first:
            self.assertTrue(first)
            with _scheduler_lease() as second:
                self.assertFalse(second)
        with _scheduler_lease() as next_batch:
            self.assertTrue(next_batch)
