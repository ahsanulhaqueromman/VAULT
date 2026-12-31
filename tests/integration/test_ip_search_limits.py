"""Real PostgreSQL concurrency and deadline tests: no devices or SNMP requests."""

from unittest.mock import patch

from django.db import connection
from django.test import TransactionTestCase
from infrastructure.accounts.models import User
from infrastructure.snmp.search_limits import GLOBAL_SLOT_BASE, USER_SLOT_BASE


class IpSearchBudgetTests(TransactionTestCase):
    def setUp(self):
        self.operator = User.objects.create(username="budget-operator", role="operator")
        self.client.force_login(self.operator)

    def search(self, **kwargs):
        return self.client.post("/api/snmp/ip-search", {"q": "192.0.2.1", **kwargs},
                                content_type="application/json", secure=True)

    def test_global_slot_is_nonblocking_across_connections_and_released(self):
        with self.settings(IP_SEARCH_CONCURRENT=1, IP_SEARCH_PER_USER=1):
            other = connection.copy()
            try:
                with other.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_lock(%s)", [GLOBAL_SLOT_BASE])
                response = self.search()
                self.assertEqual(response.status_code, 429, response.content)
                self.assertIn("busy", response.json()["error"])
                self.assertNotIn("rows", response.json())
                with other.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_unlock(%s)", [GLOBAL_SLOT_BASE])
                self.assertEqual(self.search().status_code, 200)
                # Admission released after the successful endpoint transaction.
                with other.cursor() as cursor:
                    cursor.execute("SELECT pg_try_advisory_lock(%s)", [GLOBAL_SLOT_BASE])
                    self.assertTrue(cursor.fetchone()[0])
            finally:
                other.close()

    def test_per_user_slot_is_nonblocking_and_other_users_can_search(self):
        with self.settings(IP_SEARCH_CONCURRENT=2, IP_SEARCH_PER_USER=1):
            other = connection.copy()
            try:
                with other.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_lock(%s, hashint8(%s::bigint))",
                                   [USER_SLOT_BASE, self.operator.pk])
                response = self.search()
                self.assertEqual(response.status_code, 429, response.content)
                self.assertIn("already", response.json()["error"])
                second = User.objects.create(username="budget-second", role="operator")
                self.client.force_login(second)
                self.assertEqual(self.search().status_code, 200)
            finally:
                other.close()

    def test_total_sql_deadline_cancels_and_does_not_leak_to_next_search(self):
        def slow(*args):
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_sleep(0.2)")
            return {"rows": ["not allowed"]}

        with connection.cursor() as cursor:
            cursor.execute("SHOW statement_timeout")
            previous = cursor.fetchone()[0]
        with self.settings(IP_SEARCH_TIMEOUT_SECONDS=0.04):
            with patch("infrastructure.snmp.ip_report._search", side_effect=slow):
                response = self.search()
            self.assertEqual(response.status_code, 503, response.content)
            self.assertIn("time budget", response.json()["error"])
            self.assertNotIn("rows", response.json())
        self.assertEqual(self.search().status_code, 200)
        with connection.cursor() as cursor:
            cursor.execute("SHOW statement_timeout")
            self.assertEqual(cursor.fetchone()[0], previous)

    def test_total_budget_spans_multiple_statements(self):
        def slow(*args):
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_sleep(0.09)")
                cursor.execute("SELECT pg_sleep(0.09)")
            return {"rows": ["not allowed"]}

        with self.settings(IP_SEARCH_TIMEOUT_SECONDS=0.15):
            with patch("infrastructure.snmp.ip_report._search", side_effect=slow):
                response = self.search()
            self.assertEqual(response.status_code, 503, response.content)
            self.assertNotIn("rows", response.json())
        self.assertEqual(self.search().status_code, 200)
