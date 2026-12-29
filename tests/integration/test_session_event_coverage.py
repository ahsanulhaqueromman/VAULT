"""Session history must not spend its event budget on refused sign-ins."""
from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from domain.commandlog import sessions
from infrastructure.accounts.models import User
from infrastructure.commandlog.models import CommandEvent, SyslogSource
from infrastructure.commandlog.store import DjangoSessionLogStore
from presentation.commandlog.views import session_log


class SessionEventCoverageTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.since = self.now - timedelta(hours=48)
        self.store = DjangoSessionLogStore()

    def event(self, kind, minutes, user="alice", source="192.0.2.1", device="192.0.2.10"):
        return CommandEvent(kind=kind, received_at=self.now - timedelta(minutes=minutes),
                            username=user, source_ip=source, device_ip=device,
                            command="show status" if kind == "command" else "")

    def test_device_name_search_considers_every_source_before_limiting_events(self):
        ips = [f"10.0.{i // 256}.{i % 256}" for i in range(5001)]
        SyslogSource.objects.bulk_create([SyslogSource(ip=ip, hostname=f"branch-{i}")
                                          for i, ip in enumerate(ips)], batch_size=500)
        CommandEvent.objects.bulk_create([self.event("command", 5, device=ip) for ip in ips], batch_size=500)
        names = self.store.hostnames()
        self.assertEqual(len(names), len(ips))
        history = self.store.history(self.since, None, "BRANCH-", "command", 10000, names.get)
        self.assertEqual({event["device_ip"] for event in history["events"]}, set(ips))

    def test_refused_flood_does_not_evict_successful_session(self):
        records = [self.event("login", 90), self.event("command", 89), self.event("logout", 88)]
        records.extend(self.event("login-failed", 88 + (i % 2), user=f"unknown{i % 974}") for i in range(50178))
        CommandEvent.objects.bulk_create(records, batch_size=1000)
        events, truncated = self.store.session_events(self.since, None, "", "", 20000)
        self.assertFalse(truncated)
        self.assertEqual([e["kind"] for e in events], ["login", "command", "logout"])
        out, totals = sessions.assemble(events, self.since, self.now)
        self.assertEqual(totals["sessions"], 1)
        self.assertEqual(out[0]["username"], "alice")
        self.assertEqual(CommandEvent.objects.filter(kind="login-failed").count(), 50178)
        history = self.store.history(self.since, None, "", "", 50000, lambda ip: "Lab router")
        self.assertEqual(history["totals"]["total"], 3)
        self.assertEqual({e["kind"] for e in history["events"]}, {"login", "logout", "command"})
        # Verify the authenticated API used by the browser, not just the store.
        self.client.force_login(User.objects.create_user(username="session-admin", role="admin"))
        with patch.object(session_log.radius, "nas_addresses", return_value=[]), \
                patch.object(session_log.radius, "accepted_logins", return_value=[]), \
                patch.object(session_log.radius, "accounting_stops", return_value=[]), \
                patch.object(session_log.radius, "accounting_open", return_value=[]), \
                patch.object(session_log.radius, "namer", return_value=lambda ip: "Lab router"):
            response = self.client.get("/api/radius/commands/sessions?hours=24&export=1", secure=True)
            csv = self.client.get("/api/radius/commands?hours=24&format=csv", secure=True)
        self.assertEqual(csv.status_code, 200)
        self.assertNotIn("login-failed", csv.content.decode("utf-8-sig"))
        self.assertIn("show status", csv.content.decode("utf-8-sig"))
        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertFalse(report["truncated"])
        self.assertEqual(report["totals"]["sessions"], 1)
        self.assertEqual(report["sessions"][0]["events"][0]["command"], "show status")


    def test_refused_disconnect_context_is_retained_but_not_session(self):
        CommandEvent.objects.bulk_create([
            self.event("login-failed", 10, user="Alice"),
            self.event("logout", 9, user="alice"),
            self.event("login-failed", 8, user="other"),
            self.event("login", 6, user="alice"),
            self.event("command", 5, user="alice"),
        ])
        events, truncated = self.store.session_events(self.since, None, "", "", 3)
        self.assertFalse(truncated)
        self.assertEqual([e["kind"] for e in events], ["login-failed", "logout", "login", "command"])
        out, totals = sessions.assemble(events, self.since, self.now)
        self.assertEqual(totals["sessions"], 1)
        self.assertEqual(out[0]["commands"], 1)

    def test_exact_fit_is_complete_and_real_event_overflow_is_reported(self):
        CommandEvent.objects.bulk_create([self.event("login", 20), self.event("command", 19)])
        events, truncated = self.store.session_events(self.since, None, "", "", 2)
        self.assertEqual(len(events), 2)
        self.assertFalse(truncated)
        self.event("logout", 18).save()
        events, truncated = self.store.session_events(self.since, None, "", "", 2)
        self.assertTrue(truncated)
        self.assertEqual([e["kind"] for e in events], ["command", "logout"])

    def test_sender_visibility_before_paging_beyond_500(self):
        from infrastructure.commandlog.models import SyslogSource

        SyslogSource.objects.bulk_create(
            [SyslogSource(ip=f"10.8.{i // 256}.{i % 256}", last_seen=self.now) for i in range(507)]
            + [SyslogSource(ip="192.0.2.1")]
        )
        self.client.force_login(User.objects.create_user(username="sender-admin", role="admin"))
        with (
            patch.object(session_log.radius, "nas_addresses", return_value=[("10.8.0.0/16", "cisco")]),
            patch.object(session_log.radius, "namer", return_value=lambda ip: "Lab"),
            patch.object(session_log, "history", side_effect=AssertionError("Must skip command history")),
        ):
            response = self.client.get("/api/radius/commands?receiver_only=1&size=10&page=51", secure=True)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["pagination"]["total"], 507)
        self.assertEqual(len(data["sources"]), 7)
        self.assertNotIn("events", data)
