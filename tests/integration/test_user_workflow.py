"""Account listing performance/semantics: isolated PostgreSQL integration."""
from datetime import timedelta

from django.contrib.sessions.backends.db import SessionStore
from django.db import connection
from django.test import Client, TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from config import container
from infrastructure.accounts.models import User
from infrastructure.audit.models import AuditEvent


class UserWorkflowTests(TestCase):
    def test_bulk_last_signin_matches_original_order_and_stays_bounded(self):
        first = User.objects.create(username="first", role="admin")
        online = User.objects.create(username="online", role="operator")
        inactive = User.objects.create(username="inactive", role="viewer", is_active=False)
        now = timezone.now()
        events = [
            AuditEvent(username="first", action="login.success", remote_addr="192.0.2.1"),
            AuditEvent(username="first", action="login.success", remote_addr="192.0.2.2", ts=now - timedelta(days=1)),
            AuditEvent(username="first", action="login.failed", remote_addr="192.0.2.3"),
            AuditEvent(username="FIRST", action="login.success", remote_addr="192.0.2.4"),
            AuditEvent(username="inactive", action="login.success", remote_addr="192.0.2.5"),
        ]
        AuditEvent.objects.bulk_create(events)
        session = SessionStore()
        session["_auth_user_id"] = str(online.id)
        session["_auth_user_backend"] = "django.contrib.auth.backends.ModelBackend"
        session["_auth_user_hash"] = online.get_session_auth_hash()
        session["_last_seen"] = now.timestamp()
        session.save()
        stale = SessionStore()
        stale["_auth_user_id"] = str(first.id)
        stale["_last_seen"] = (now - timedelta(hours=1)).timestamp()
        stale.set_expiry(-1)
        stale.save()
        for count, additional in ((11, 8), (101, 90)):
            User.objects.bulk_create([User(username=f"sample-{count}-{i:03}", role="viewer") for i in range(additional)])
            with CaptureQueriesContext(connection) as queries:
                rows = container.accounts().user_rows()
            self.assertEqual(len(rows), count)
            self.assertLessEqual(len(queries), 5)
            self.assertEqual([row["username"] for row in rows], sorted(row["username"] for row in rows))
            by_name = {row["username"]: row for row in rows}
            self.assertEqual(by_name["first"]["last_login_ip"], "192.0.2.2")
            self.assertTrue(by_name["first"]["first"])
            self.assertFalse(by_name["first"]["online"])
            self.assertTrue(by_name["online"]["online"])
            self.assertEqual(by_name["online"]["last_login_ip"], "")
            self.assertFalse(by_name["inactive"]["online"])
            self.assertFalse(by_name["inactive"]["active"])
            self.assertEqual(by_name["inactive"]["last_login_ip"], "192.0.2.5")

    def test_two_sessions_are_distinct_and_leave_when_signed_out(self):
        password = "Integration session password 123!"
        admin = User.objects.create_user(username="session-admin", password=password, role="admin")
        reader = User.objects.create_user(username="session-reader", password=password, role="viewer")
        self.client.force_login(admin)
        desktop, mobile = Client(), Client()
        for browser, ip, agent in (
            (desktop, "192.0.2.11", "Mozilla/5.0 (X11; Linux) Chrome/125.0"),
            (mobile, "192.0.2.12", "Mozilla/5.0 (Linux; Android) Chrome/125.0"),
        ):
            response = browser.post("/login", {"username": reader.username, "password": password},
                                    REMOTE_ADDR=ip, HTTP_USER_AGENT=agent)
            self.assertEqual(response.status_code, 302)
        def reader_row():
            response = self.client.get("/api/users")
            self.assertEqual(response.status_code, 200)
            return next(r for r in response.json() if r["id"] == reader.id)
        row = reader_row()
        self.assertTrue(row["online"])
        self.assertEqual(row["last_login_ip"], "192.0.2.12")
        self.assertEqual(len(row["active_sessions"]), 2)
        self.assertEqual({(s["ip"], s["browser"]) for s in row["active_sessions"]},
                         {("192.0.2.11", "Chrome on Linux"), ("192.0.2.12", "Chrome on Android")})
        self.assertTrue(all(set(s) == {"ip", "browser", "last_seen"} for s in row["active_sessions"]))
        self.assertEqual(mobile.get("/api/users", REMOTE_ADDR="192.0.2.12", HTTP_USER_AGENT="Mozilla/5.0 (Linux; Android) Chrome/125.0").status_code, 403)
        # Same NAT IP still represents two independent sessions.
        desktop.get("/api/me", REMOTE_ADDR="192.0.2.12", HTTP_USER_AGENT="Mozilla/5.0 (X11; Linux) Chrome/125.0")
        row = reader_row()
        self.assertEqual(len(row["active_sessions"]), 2)
        self.assertEqual({s["ip"] for s in row["active_sessions"]}, {"192.0.2.12"})
        mobile.post("/logout")
        self.assertEqual(len(reader_row()["active_sessions"]), 1)
        session = desktop.session
        session["_last_seen"] = (timezone.now() - timedelta(minutes=6)).timestamp()
        session.save()
        self.assertFalse(reader_row()["online"])
        self.assertEqual(reader_row()["active_sessions"], [])
        self.assertEqual(reader_row()["last_login_ip"], "192.0.2.12")

    def test_legacy_session_metadata_backfills_without_guessing_or_resetting_activity(self):
        admin = User.objects.create_user(username="admin-test", role="admin")
        reader = User.objects.create_user(username="legacy-reader", role="viewer")
        self.client.force_login(admin)
        legacy = Client()
        legacy.force_login(reader)
        stamp = int(timezone.now().timestamp())
        session = legacy.session
        session["_created_at"] = session["_last_activity"] = session["_last_seen"] = stamp
        session.save()
        def sessions():
            return next(r for r in self.client.get("/api/users").json() if r["id"] == reader.id)["active_sessions"]
        self.assertEqual(len(sessions()), 1)
        self.assertEqual(sessions()[0]["ip"], "")
        self.assertEqual(sessions()[0]["browser"], "")
        legacy.get("/api/me", REMOTE_ADDR="192.0.2.13", HTTP_USER_AGENT="Firefox/125.0 Linux")
        self.assertEqual(sessions()[0]["ip"], "192.0.2.13")
        self.assertEqual(sessions()[0]["browser"], "Firefox on Linux")
        self.assertEqual(legacy.session["_last_activity"], stamp)
        self.assertEqual(legacy.session["_created_at"], stamp)
        # A password change invalidates the old authentication hash.
        reader.set_password("Another test password 123!")
        reader.save(update_fields=["password"])
        self.assertEqual(sessions(), [])

    def test_locked_login_is_audited_without_changing_threshold(self):
        admin = User.objects.create_user(username="auditor", role="admin")
        self.client.force_login(admin)
        outsider = Client()
        # Actual policy: four unknown-account failures from one address lock that address.
        for i in range(5):
            response = outsider.post("/login", {"username": f"missing-{i}", "password": "bad"},
                                     REMOTE_ADDR="192.0.2.72", HTTP_USER_AGENT="Firefox/125.0 Linux")
            self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Too many failed sign-in attempts")
        out = self.client.get("/api/users/signins", {"result": "Blocked", "q": "192.0.2.72"}).json()
        self.assertEqual(out["summary"]["blocked_24h"], 1)
        self.assertEqual(out["summary"]["failed_24h"], 4)
        self.assertEqual(len(out["rows"]), 1)
        self.assertEqual(out["rows"][0]["account"], "missing-4")
        self.assertEqual(out["rows"][0]["result"], "Blocked")
        self.assertEqual(out["rows"][0]["ip"], "192.0.2.72")
        self.assertEqual(out["rows"][0]["browser"], "Firefox on Linux")

        # Flood the already throttled endpoint only in the isolated test client.
        for i in range(80):
            response = outsider.post("/login", {"username": f"rotated-{i}", "password": "bad"},
                                     REMOTE_ADDR="192.0.2.72", HTTP_USER_AGENT="Firefox/125.0 Linux")
            self.assertContains(response, "Too many failed sign-in attempts")
        blocked = AuditEvent.objects.filter(action="login.blocked")
        self.assertEqual(blocked.count(), 1)
        container.audit().flush_blocked(force=True)
        self.assertEqual(blocked.count(), 2)
        out = self.client.get("/api/users/signins", {"result": "Blocked", "q": "192.0.2.72"}).json()
        self.assertEqual(out["summary"]["blocked_24h"], 81)
        self.assertEqual(out["summary"]["failed_24h"], 4)
        self.assertEqual(sorted(r["occurrences"] for r in out["rows"]), [1, 80])
        self.assertEqual(next(r for r in out["rows"] if r["occurrences"] == 80)["account"], "")
        self.assertEqual(len({r["id"] for r in out["rows"]}), 2)
        # Previous binary can omit the new column (rollback compatibility).
        with connection.cursor() as cursor:
            cursor.execute("INSERT INTO backups_auditevent (ts, username, action, target, detail) "
                           "VALUES (CURRENT_TIMESTAMP, %s, %s, %s, %s)", ["legacy", "login.success", "legacy", ""])
        self.assertEqual(AuditEvent.objects.get(username="legacy").occurrences, 1)
