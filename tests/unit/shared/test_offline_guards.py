"""Exercise infrastructure boundaries without starting Django, a live service or a database."""
import importlib.util
import io
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


def isolated(name, *dependencies):
    spec = importlib.util.find_spec(name)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {dep: mock.MagicMock() for dep in dependencies}):
        spec.loader.exec_module(module)
    return module


class GuardTests(unittest.TestCase):
    def test_background_polls_cannot_extend_idle_session(self):
        web = isolated("core.middleware", "django.conf", "django.contrib.auth", "django.http", "django.shortcuts")
        web.settings = SimpleNamespace(SESSION_MINUTES=5)
        middleware = web.ActiveUserMiddleware(lambda request: "ok")
        session = {"_created_at": 100, "_last_seen": 100}
        req = SimpleNamespace(session=session, path="/api/me", headers={},
                              user=SimpleNamespace(is_authenticated=True, is_active=True))
        with mock.patch.object(web.time, "time", side_effect=[160, 220, 280, 340, 400]):
            for _ in range(4):
                self.assertEqual(middleware(req), "ok")
            self.assertEqual(session["_last_seen"], 340)
            self.assertEqual(session["_last_activity"], 100)
            req.headers["X-Vault-Activity"] = "1"
            middleware(req)
            web.logout.assert_called_once_with(req)
            self.assertEqual(web.JsonResponse.call_args.kwargs["status"], 401)

    def test_active_session_renews_without_resetting_absolute_deadline(self):
        web = isolated("core.middleware", "django.conf", "django.contrib.auth", "django.http", "django.shortcuts")
        web.settings = SimpleNamespace(SESSION_MINUTES=5, SESSION_ABSOLUTE_MAX_SECONDS=400)
        middleware = web.ActiveUserMiddleware(lambda request: "ok")
        session = {"_created_at": 100, "_last_activity": 100}
        req = SimpleNamespace(session=session, path="/api/me", headers={"X-Vault-Activity": "1"},
                              user=SimpleNamespace(is_authenticated=True, is_active=True))
        with mock.patch.object(web.time, "time", side_effect=[390, 501]):
            self.assertEqual(middleware(req), "ok")
            self.assertEqual(session["_last_activity"], 390)
            middleware(req)
            web.logout.assert_called_once_with(req)

    def test_archive_read_failure_closes_spool_and_discards_partial_results(self):
        storage = isolated("infrastructure.backups.repositories", "django.core.cache", "django.conf",
                           "django.utils", "core.utils")
        storage._walk_versions = mock.Mock(return_value=[Path("switch_20261201_020000.txt")])
        storage.read_text = mock.Mock(side_effect=["ok", OSError("gone")])
        spool = io.BytesIO()
        with mock.patch.object(storage.tempfile, "SpooledTemporaryFile", return_value=spool):
            with self.assertRaises(storage.ApiError) as error:
                storage.zip_of([Path("a"), Path("b")], transform=str)
            self.assertEqual(error.exception.status, 409)
            self.assertTrue(spool.closed)
        with self.assertRaises(storage.ApiError) as error:
            storage.zip_of([])
        self.assertEqual(error.exception.status, 404)

    def test_expired_retries_are_audited_and_maintenance_alerts_muted(self):
        scheduler = isolated("infrastructure.scheduling.services", "django.conf", "django.db", "django.utils",
                             "infrastructure.scheduling.models", "infrastructure.scheduling.selectors",
                             "infrastructure.shared.db_locks")
        devices = [SimpleNamespace(id=i, ip=f"192.0.2.{i}") for i in (1, 2)]
        audit, alerts, directory = mock.MagicMock(), mock.MagicMock(), mock.MagicMock()
        directory.maintenance_ids.return_value = {2}
        with mock.patch.dict(sys.modules, {"infrastructure.audit.models": audit, "core.alerts": alerts,
                                           "infrastructure.devices.queries": directory}):
            scheduler._record_expirations(devices, 7)
            scheduler._notify_expirations(devices, 7)
        self.assertEqual(audit.AuditEvent.call_count, 2)
        audit.AuditEvent.objects.bulk_create.assert_called_once()
        alerts.send_alert.assert_called_once()
        self.assertIn("192.0.2.1", alerts.send_alert.call_args.args[1])
        self.assertNotIn("192.0.2.2", alerts.send_alert.call_args.args[1])
