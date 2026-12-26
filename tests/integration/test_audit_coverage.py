"""Coverage is admin-only and unavailable diagnostics do not mean zero findings."""
from unittest.mock import patch

from django.db import ProgrammingError, connection
from django.test import TestCase

from domain.shared.errors import Unavailable
from infrastructure.accounts.models import User
from infrastructure.audit.models import AuditEvent
from infrastructure.monitoring.adapters import RadiusAccess
from infrastructure.radius import selectors
from presentation.backups.views import backups_uc


class CoverageTests(TestCase):
    def test_admin_coverage_opt_in_legacy_list_and_viewer_denial(self):
        self.client.force_login(User.objects.create_user(username="reader", role="viewer"))
        self.assertEqual(self.client.get("/api/audit?coverage=1", secure=True).status_code, 403)
        self.client.force_login(User.objects.create_user(username="owner", role="admin"))
        with patch.object(backups_uc.radius, "admin_events", side_effect=Unavailable("private detail")):
            response = self.client.get("/api/audit?coverage=1", secure=True)
            self.assertNotContains(response, "private detail")
            self.assertTrue(response.json()["partial"])
            legacy = self.client.get("/api/audit", secure=True).json()
            self.assertIsInstance(legacy, list)
            self.assertEqual(response.json()["rows"], legacy)
        with patch.object(backups_uc.radius, "admin_events", return_value=[]):
            self.assertFalse(self.client.get("/api/audit?coverage=1", secure=True).json()["partial"])

    def test_missing_radius_audit_table_keeps_portal_history(self):
        self.client.force_login(User.objects.create_user(username="owner", role="admin"))
        AuditEvent.objects.create(action="device.add", target="portal-record")
        with patch.object(selectors.AuditLog.objects, "all", side_effect=ProgrammingError("private detail")):
            response = self.client.get("/api/audit?coverage=1", secure=True)
            self.assertNotContains(response, "private detail")
            self.assertTrue(response.json()["partial"])
            self.assertEqual(response.json()["rows"][0]["target"], "portal-record")

    def test_audit_window_exact_fit_and_overflow(self):
        self.client.force_login(User.objects.create_user(username="owner", role="admin"))
        AuditEvent.objects.bulk_create([AuditEvent(action="device.add", target=str(i)) for i in range(1000)])
        with patch.object(backups_uc.radius, "admin_events", return_value=[]):
            url = "/api/audit?coverage=1&limit=5000"
            self.assertFalse(self.client.get(url, secure=True).json()["truncated"])
            AuditEvent.objects.create(action="device.add", target="newest")
            page = self.client.get(url, secure=True).json()
            self.assertTrue(page["truncated"])
            self.assertEqual(len(page["rows"]), 1000)
            self.assertEqual(page["rows"][0]["target"], "newest")

    def test_limit_check_zero_findings_then_violation_and_failed_enrichment(self):
        with connection.cursor() as cur:
            cur.execute("CREATE TEMP TABLE radpostauth (id int, username text, reply text, "
                        "nasipaddress text, authdate timestamp) ON COMMIT DROP")
            cur.execute("CREATE TEMP TABLE dbms_user_nas (username text, nasname text) ON COMMIT DROP")
            cur.execute("INSERT INTO dbms_user_nas VALUES ('sample', '192.0.2.1')")
        with patch.object(selectors, "DB", "default"), \
                patch.object(selectors, "_login_columns", return_value={"nasipaddress"}), \
                patch.object(selectors, "_last_user_change", return_value={}) as history, \
                patch.object(selectors, "_last_nas_change", return_value={}), \
                patch.object(selectors, "device_namer", return_value=lambda ip: "router"), \
                patch.object(selectors, "login_summary", return_value={"total": 1}):
            self.assertEqual(selectors.limit_diagnostic(), ("checked", []))
            self.assertEqual(RadiusAccess().summary(24)["violations"], 0)
            with connection.cursor() as cur:
                cur.execute("INSERT INTO radpostauth VALUES "
                            "(1, 'sample', 'Access-Accept', '192.0.2.2', now() AT TIME ZONE 'UTC')")
            self.assertEqual(selectors.limit_violations()[0]["username"], "sample")
            history.side_effect = TimeoutError()
            self.assertEqual(RadiusAccess().summary(24), {"total": 1, "violations": None})

    def test_radius_diagnostics_distinguish_missing_schema_and_read_failures(self):
        with patch.object(selectors, "_login_columns", return_value={"username", "authdate", "reply"}):
            self.assertEqual(selectors.limit_diagnostic(), ("unsupported", []))
        with patch.object(selectors, "disabled_users", return_value=set()):
            self.assertEqual(selectors.deactivation_diagnostic(), ("not_applicable", []))
        with patch.object(selectors, "_login_columns", side_effect=RuntimeError("private detail")), \
                patch.object(selectors, "disabled_users", return_value={"sample"}):
            self.assertEqual(selectors.limit_diagnostic(), ("unavailable", []))
            self.assertEqual(selectors.deactivation_diagnostic(), ("unavailable", []))
