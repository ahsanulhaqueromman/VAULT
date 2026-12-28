"""Test alert admission without starting workers or contacting recipients."""
import os
import threading
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from core import alerts


class AlertAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.capacity = threading.BoundedSemaphore(1)
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {"DBMS_ALERT_EMAILS": "test@example.invalid"}))
        stack.enter_context(patch.object(alerts, "_DEDUP_SENT", {}))
        stack.enter_context(patch.object(alerts, "_ALERT_SEM", self.capacity))
        self.worker = stack.enter_context(patch.object(alerts.threading, "Thread")).return_value

    def test_only_rejected_admissions_request_a_retry(self):
        self.capacity.acquire()
        self.assertIs(alerts.send_alert("Ping", "event", "ping"), False)
        self.capacity.release()
        self.worker.start.side_effect = [RuntimeError(), None]
        self.assertIs(alerts.send_alert("Ping", "event", "ping"), False)
        self.assertIs(alerts.send_alert("Ping", "event", "ping"), True)
        self.assertIs(alerts.send_alert("Ping", "event", "ping"), True)
        self.assertEqual(self.worker.start.call_count, 2)

    def test_full_queue_allows_next_attempt_then_suppresses_duplicates(self):
        self.capacity.acquire()
        with self.assertLogs("core.alerts", level="WARNING"):
            alerts.send_alert("Power", "test", dedup_key="psu")
        self.worker.start.assert_not_called()
        self.capacity.release()
        alerts.send_alert("Power", "test", dedup_key="psu")
        self.worker.start.assert_called_once()
        self.capacity.release()
        alerts.send_alert("Power", "test", dedup_key="psu")
        self.worker.start.assert_called_once()
        self.assertTrue(self.capacity.acquire(blocking=False))

    def test_start_failure_releases_capacity_and_cooldown(self):
        self.worker.start.side_effect = [RuntimeError("thread unavailable"), None]
        with self.assertLogs("core.alerts", level="WARNING"):
            alerts.send_alert("Power", "test", dedup_key="psu")
        alerts.send_alert("Power", "test", dedup_key="psu")
        self.assertEqual(self.worker.start.call_count, 2)
