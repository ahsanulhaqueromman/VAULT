"""Portal authentication windows use the shared PostgreSQL database, even between workers."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest.mock import patch

from django.db import connections
from django.test import Client, TestCase, TransactionTestCase
from django.utils import timezone

from config import container
from domain.accounts import rules
from domain.shared.errors import TooManyAttempts, ValidationError
from infrastructure.accounts.models import ThrottleWindow, User
from infrastructure.accounts.throttle import DatabaseLoginThrottle, clear_expired_windows


class ThrottleTests(TestCase):
    def test_blocked_attempt_is_audited_separately(self):
        self.client.force_login(User.objects.create_user(username="auditor", role="admin"))
        outside = Client()
        with patch.object(container.accounts().passwords, "verify", return_value=False) as verify:
            for n in range(rules.MAX_FAILS_PER_IP + 1):
                response = outside.post("/login", {"username": f"sample-{n}", "password": "placeholder"},
                                        REMOTE_ADDR="192.0.2.73", HTTP_USER_AGENT="Firefox/125.0 Linux")
        self.assertContains(response, "Too many failed sign-in attempts")
        self.assertEqual(verify.call_count, rules.MAX_FAILS_PER_IP)
        data = self.client.get("/api/users/signins", {"result": "Blocked", "q": "192.0.2.73"}).json()
        self.assertEqual(data["summary"]["blocked_24h"], 1)
        self.assertEqual(data["summary"]["failed_24h"], rules.MAX_FAILS_PER_IP)
        self.assertEqual(len(data["rows"]), 1)
        self.assertEqual(data["rows"][0]["result"], "Blocked")
        self.assertEqual(data["rows"][0]["browser"], "Firefox on Linux")
        self.assertEqual(data["rows"][0]["account"], f"sample-{rules.MAX_FAILS_PER_IP}")

    def test_password_failures_commit_before_validation_errors(self):
        account = User.objects.create_user(username="sample")
        uc = container.accounts()
        with patch.object(uc.passwords, "verify", return_value=False) as verify:
            for _ in range(rules.MAX_FAILS):
                with self.assertRaises(ValidationError):
                    uc.change_own_password(account, "placeholder", "new")
            with self.assertRaises(TooManyAttempts):
                uc.change_own_password(account, "placeholder", "new")
            self.assertEqual(verify.call_count, rules.MAX_FAILS)

    def test_expiry_and_known_browser_preserve_address_policy(self):
        throttle, ip = DatabaseLoginThrottle(), "192.0.2.31"
        for n in range(rules.MAX_FAILS_PER_IP):
            with throttle.attempt(ip, str(n)):
                throttle.register_failure(ip, str(n))
        self.assertTrue(throttle.is_locked(ip, "example"))
        self.assertFalse(throttle.is_locked(ip, "example", known_browser=True))
        with throttle.attempt(ip, "example"):
            throttle.clear(ip, "example")
        self.assertTrue(throttle.is_locked(ip, "example"))
        ThrottleWindow.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertFalse(throttle.is_locked(ip, "example"))
        with throttle.attempt(ip, "example"):
            throttle.register_failure(ip, "example")
        clear_expired_windows()
        self.assertEqual(ThrottleWindow.objects.count(), 3)
        self.assertFalse(throttle.is_locked(ip, "example"))

    def test_account_limit_across_addresses_and_case(self):
        throttle = DatabaseLoginThrottle()
        for n in range(rules.MAX_FAILS_PER_ACCOUNT):
            ip = f"192.0.2.{n+1}"
            with throttle.attempt(ip, "Sample"):
                throttle.register_failure(ip, "Sample")
        self.assertTrue(throttle.is_locked("192.0.2.99", "sample", known_browser=True))


class ConcurrentThrottleTests(TransactionTestCase):
    def test_workers_share_one_limit_and_serialize_first_failure(self):
        count = rules.MAX_FAILS_PER_IP + 2
        start = Barrier(count, timeout=15)

        def worker(n):
            throttle = DatabaseLoginThrottle()
            ip, name = "192.0.2.4", f"sample-{n}"
            try:
                start.wait()
                with throttle.attempt(ip, name):
                    if throttle.is_locked(ip, name):
                        return "blocked"
                    throttle.register_failure(ip, name)
                    return "counted"
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=count) as pool:
            outcomes = list(pool.map(worker, range(count)))
        self.assertEqual(outcomes.count("counted"), rules.MAX_FAILS_PER_IP)
        self.assertEqual(outcomes.count("blocked"), 2)
        self.assertTrue(DatabaseLoginThrottle().is_locked("192.0.2.4", "other"))
