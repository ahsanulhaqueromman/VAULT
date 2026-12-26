"""Backups: the rules and use cases, with in-memory ports (no database, no SSH, no backup files)."""
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from application.backups.use_cases import BackupUseCases
from domain.backups import rules
from domain.shared.errors import Unavailable, ValidationError

BD = timezone(timedelta(hours=6))
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=BD)


def entry(id_, minutes_ago, action):
    return SimpleNamespace(id=id_, ts=NOW - timedelta(minutes=minutes_ago), username="admin", action=action,
                           target="t", detail="", remote_addr="203.0.113.1")


def report():
    return {"devices": [{"device": "sw1", "timeline": [{"preview": ["+ snmp-agent community read s3cret"]}]}]}


class Queries:
    def __init__(self):
        self.asked = []

    def log_rows(self, status, period, q, limit):
        self.asked.append(limit)
        return []

    def job_history(self, limit=200):
        self.asked.append(limit)
        return {"jobs": []}

    def notifications(self):
        return [{"key": "info", "severity": "info"}, {"key": "failed", "severity": "critical"}]

    def version_path(self, device, filename):
        return Path("/data") / device / filename

    def version_bytes(self, device, filename):
        return b"full config"

    def version_text(self, device, filename, masked=False):
        return f"text masked={masked}"

    def version_diff(self, device, a, b, masked=False):
        return f"{a}..{b}"

    def zip_selected(self, names, every_version, masked=False):
        return names, every_version


class Actions:
    def __init__(self):
        self.calls = []

    def start_manual_backup(self, ids, force_ssh, started_by):
        self.calls.append((ids, force_ssh, started_by))
        return "job1", len(ids) or 9

    def delete_selected_backups(self, names):
        return len(names), 3


class Reports:
    def change_report(self, months=None, start=None, end=None):
        self.window = {"months": months, "start": start, "end": end}
        return report()


class Summary:
    def build_pdf(self, period, show_users=True):
        self.show_users = show_users
        return b"%PDF", f"{period}.pdf"


class Audit:
    def recent(self, limit):
        return [entry(1, 5, "device.add"), entry(2, 1, "backup.stop")]


class Radius:
    def __init__(self, down=False, violations=()):
        self.down, self.violations = down, list(violations)

    def admin_events(self, limit=500):
        if self.down:
            raise Unavailable("down")
        return [entry(7, 3, "radius.user.create")]

    def limit_diagnostic(self, hours=24):
        if self.down:
            raise Unavailable("down")
        return "checked", self.violations


def make(radius=None):
    return BackupUseCases(Queries(), Actions(), None, Reports(), Summary(), Audit(), radius or Radius(),
                          clock=lambda: NOW)


class RuleTests(unittest.TestCase):
    def test_limit(self):
        self.assertEqual((rules.limit(None, 200, 200), rules.limit("5000", 1, 1000), rules.limit("0", 1, 9)),
                         (200, 1000, 1))
        for bad in ("", "ten"):
            with self.assertRaises(ValidationError):
                rules.limit(bad, 1, 9)

    def test_device_ids_and_names(self):
        self.assertEqual((rules.device_ids(None), rules.device_ids([3, 1])), ([], [3, 1]))
        for bad in ("1,2", [1, "2"], [True]):
            with self.assertRaises(ValidationError):
                rules.device_ids(bad)
        self.assertEqual((rules.names(["a", 1, "b"]), rules.names("a"), rules.names(None)), (["a", "b"], [], []))

    def test_month_range(self):
        start, end = rules.month_range("2026-11", "2026-12", BD)
        self.assertEqual((start, end), (datetime(2026, 11, 1, tzinfo=BD), datetime(2026, 12, 31, 23, 59, 59, tzinfo=BD)))
        with self.assertRaisesRegex(ValidationError, "start month must not be after"):
            rules.month_range("2026-03", "2026-01", BD)
        with self.assertRaisesRegex(ValidationError, "both a start month and an end month"):
            rules.month_range("2026-03", "", BD)

    def test_report_window(self):
        self.assertEqual(rules.report_window(None, None, None, NOW), {"months": 1})
        self.assertEqual(rules.report_window("12", "", "", NOW), {"months": 12})
        self.assertEqual(rules.report_window(None, "2026-10", "2026-10", NOW)["start"], datetime(2026, 10, 1, tzinfo=BD))
        for args in (("2", None, None), ("x", None, None), (None, "2027-01", "2027-02")):
            with self.assertRaises(ValidationError):
                rules.report_window(*args, NOW)

    def test_protect_previews(self):
        self.assertEqual(rules.protect_previews(report(), True, False)["devices"][0]["timeline"][0]["preview"],
                         ["+ snmp-agent community read s3cret"])
        masked = rules.protect_previews(report(), True, True)["devices"][0]["timeline"][0]["preview"][0]
        self.assertNotIn("s3cret", masked)
        hidden = rules.protect_previews(report(), False, True)
        self.assertEqual((hidden["preview_hidden"], hidden["devices"][0]["timeline"][0]["preview"]), (True, []))

    def test_limit_notice(self):
        self.assertIsNone(rules.limit_notice([]))
        notice = rules.limit_notice([{"username": u} for u in "abcdefg"] + [{"username": "a"}])
        self.assertEqual((notice["count"], notice["detail"]), (7, "a, b, c, d, e and 2 more"))
        self.assertEqual(rules.limit_notice([{"username": "x"}])["title"], "Device limits not enforced for 1 RADIUS user")


class UseCaseTests(unittest.TestCase):
    def test_start_checks_the_ids(self):
        uc = make()
        self.assertEqual(uc.start(None, "yes", "op"), ("job1", 9))
        self.assertEqual(uc.actions.calls, [([], False, "op")])
        with self.assertRaises(ValidationError):
            uc.start("all", True, "op")

    def test_limits_are_applied(self):
        uc = make()
        uc.logs("ALL", "ALL", "", None)
        uc.history("999")
        self.assertEqual(uc.queries.asked, [1000, 200])

    def test_audit_coverage_distinguishes_partial_empty_and_truncated(self):
        uc = make()
        full = uc.audit_page("3")
        self.assertFalse(full["partial"])
        self.assertFalse(full["truncated"])
        self.assertEqual(full["rows"], uc.audit_trail("3"))
        short = uc.audit_page("2")
        self.assertTrue(short["truncated"])
        self.assertEqual([r["id"] for r in short["rows"]], ["p2", "r7"])
        down = make(Radius(down=True))
        down.audit.recent = lambda limit: []
        result = down.audit_page("5000")
        self.assertEqual(result, {"rows": [], "partial": True, "truncated": False, "limit": 1000})
        down.radius.down = False
        self.assertFalse(down.audit_page()["partial"])

    def test_audit_trail_merges_and_survives_radius_down(self):
        self.assertEqual([r["id"] for r in make().audit_trail()], ["p2", "r7", "p1"])
        self.assertEqual([r["area"] for r in make(Radius(down=True)).audit_trail("1")], ["Panel"])

    def test_notifications(self):
        items = make(Radius(violations=[{"username": "bob"}])).notifications(show_radius=True)["items"]
        self.assertEqual([i["key"] for i in items], ["failed", "radius-limit", "info"])
        self.assertEqual(len(make(Radius(violations=[{"username": "bob"}])).notifications(False)["items"]), 2)

    def test_unavailable_notification_sources_are_not_all_clear(self):
        from unittest.mock import Mock
        uc = make(Radius(down=True))
        uc.queries.notifications = lambda: []
        uc.pings = Mock()
        uc.pings.offline_alerts.side_effect = TimeoutError()
        items = uc.notifications(True)["items"]
        self.assertEqual({i["key"] for i in items}, {"radius-diagnostic-unavailable", "ping-state-unavailable"})
        self.assertNotIn("radius-diagnostic-unavailable", [i["key"] for i in uc.notifications(False)["items"]])
        uc.radius.down = False
        uc.pings.offline_alerts.side_effect = None
        uc.pings.offline_alerts.return_value = {"seq": 1, "events": []}
        self.assertEqual(uc.notifications(True)["items"], [])

    def test_hardware_alarms_join_the_notifications(self):
        class Alarms:
            def __init__(self, broken=False):
                self.broken = broken

            def alarm_notices(self):
                if self.broken:
                    raise RuntimeError("database down")
                return [{"key": "hardware-cpu", "severity": "warning"}]

            def ringing(self):
                if self.broken:
                    raise RuntimeError("database down")
                return {"sound": True, "rows": [{"id": 1}]}

        uc = make()
        uc.alarms = Alarms()
        self.assertEqual([i["key"] for i in uc.notifications(False)["items"]], ["failed", "hardware-cpu", "info"])
        self.assertEqual(uc.notifications(False)["ringing"], {"sound": True, "rows": [{"id": 1}]})
        uc.alarms = Alarms(broken=True)
        self.assertEqual([i["key"] for i in uc.notifications(False)["items"]], ["failed", "info"])
        self.assertEqual([i["key"] for i in make(Radius(down=True)).notifications(True)["items"]],
                         ["failed", "radius-diagnostic-unavailable", "info"])

    def test_logins_without_radius_are_for_administrators(self):
        class Alarms:
            def alarm_notices(self):
                return []

            def break_glass_notice(self):
                return {"key": "break-glass", "severity": "critical"}

            def ringing(self):
                return {"sound": False, "rows": []}

        uc = make()
        uc.alarms = Alarms()
        self.assertNotIn("break-glass", [i["key"] for i in uc.notifications(False)["items"]])
        self.assertIn("break-glass", [i["key"] for i in uc.notifications(True)["items"]])

    def test_offline_device_alerts_join_notifications_and_survive_errors(self):
        class Pings:
            def __init__(self, broken=False):
                self.broken = broken

            def offline_alerts(self):
                if self.broken:
                    raise RuntimeError("cache error")
                return {
                    "notice": {"key": "devices-offline", "severity": "critical", "icon": "offline", "count": 1},
                    "events": [{"seq": 3, "kind": "down", "id": "1", "name": "core-1", "ip": "10.0.0.1"}],
                    "sound": True,
                    "seq": 3,
                }

        uc = make()
        uc.pings = Pings()
        res = uc.notifications(False)
        self.assertEqual([i["key"] for i in res["items"]], ["failed", "devices-offline", "info"])
        self.assertEqual(res["offline"]["seq"], 3)
        self.assertTrue(res["offline"]["sound"])

        uc.pings = Pings(broken=True)
        res_err = uc.notifications(False)
        self.assertEqual([i["key"] for i in res_err["items"]], ["failed", "ping-state-unavailable", "info"])
        self.assertEqual(res_err["offline"], {"sound": False, "seq": None, "events": []})

    def test_download_masks_for_non_administrators(self):
        uc = make()
        self.assertEqual(uc.download("sw1", "a.cfg", True), ("text", "a.cfg", "text masked=True"))
        self.assertEqual(uc.download("sw1", "a.cfg", False), ("bytes", "a.cfg", b"full config"))

    def test_diff_needs_two_versions(self):
        self.assertEqual(make().diff("sw1", "a", "b", False), "a..b")
        with self.assertRaises(ValidationError):
            make().diff("sw1", "a", "", False)

    def test_zip_and_delete_clean_the_names(self):
        uc = make()
        self.assertEqual(uc.zip_selected(["sw1", 5], 1, False), (["sw1"], True))
        self.assertEqual(uc.delete_selected(None), (0, 3))

    def test_change_report(self):
        uc = make()
        data = uc.change_report("3", None, None, can_read=False, masked=True)
        self.assertEqual((uc.reports.window["months"], data["preview_hidden"]), (3, True))
        uc.change_report(None, "2026-01", "2026-02", can_read=True, masked=False)
        self.assertEqual(uc.reports.window["end"], datetime(2026, 2, 28, 23, 59, 59, tzinfo=BD))

    def test_summary_pdf(self):
        self.assertEqual(make().summary_pdf("monthly"), (b"%PDF", "monthly.pdf"))
        with self.assertRaises(ValidationError):
            make().summary_pdf("daily")

    def test_summary_pdf_hides_radius_user_names_unless_asked(self):
        uc = make()
        uc.summary_pdf("weekly")
        self.assertTrue(uc.summary.show_users)
        uc.summary_pdf("weekly", show_users=False)
        self.assertFalse(uc.summary.show_users)

    def test_viewer_can_read_full_backup_but_cannot_search_or_download_config(self):
        import json
        import sys
        from types import SimpleNamespace
        from unittest import mock

        class FakeResponse:
            def __init__(self, body=b"", status=200, **kw):
                self.body = body
                self.status_code = status
                self.headers = dict(kw)

            def __setitem__(self, k, v):
                self.headers[k] = v

        class ViewerUser:
            pk = 7
            username = "viewer1"
            is_authenticated = True
            is_active = True
            is_superuser = False

            def has_role(self, role):
                return role == "viewer"

        class OperatorUser(ViewerUser):
            username = "operator1"

            def has_role(self, role):
                return role in {"viewer", "operator"}

        fake_bk = mock.MagicMock()
        fake_bk.text.side_effect = lambda device, filename, masked: "masked-config" if masked else "full-test-config"
        fake_snmp = mock.MagicMock()
        fake_snmp.live_device.return_value = {
            "polled_at": datetime(2026, 12, 18, 13, 0, tzinfo=timezone.utc),
            "cached": False,
            "port_count": 2,
            "ports_up": 1,
            "interfaces": [],
            "neighbors": [],
        }
        container_mod = mock.MagicMock()
        container_mod.container.backups.return_value = fake_bk
        container_mod.container.snmp.return_value = fake_snmp

        def _json_resp(data, status=200, safe=True):
            return FakeResponse(json.dumps(data).encode(), status=status)

        django_http = SimpleNamespace(
            FileResponse=FakeResponse,
            HttpResponse=FakeResponse,
            Http404=type("Http404", (Exception,), {}),
            JsonResponse=_json_resp,
        )
        fake_mods = {
            "django": mock.MagicMock(),
            "django.core": mock.MagicMock(),
            "django.core.cache": mock.MagicMock(),
            "django.http": django_http,
            "django.utils": mock.MagicMock(),
            "config": container_mod,
            "core.utils": mock.MagicMock(fmt_dt=lambda x: str(x)),
            "presentation.shared": mock.MagicMock(),
            "presentation.shared.audit": mock.MagicMock(),
            "presentation.shared.notifications": mock.MagicMock(),
            "presentation.snmp.serializers": mock.MagicMock(),
        }
        for mod in ("core.api", "presentation.backups.views", "presentation.snmp.views"):
            sys.modules.pop(mod, None)
        with mock.patch.dict(sys.modules, fake_mods):
            try:
                from presentation.backups import views as bk_views
                from presentation.snmp import views as snmp_views

                user = ViewerUser()
                req_view = SimpleNamespace(method="GET", path="/api/backups/sw1/a.txt", GET={}, user=user)
                resp_view = bk_views.backup_file(req_view, "sw1", "a.txt")
                self.assertEqual(resp_view.status_code, 200)
                self.assertEqual(resp_view.body, "full-test-config")
                fake_bk.text.assert_called_once_with("sw1", "a.txt", False)
                self.assertEqual(bk_views.diff(req_view, "sw1").status_code, 403)
                search = SimpleNamespace(method="POST", path="/api/config-search", GET={}, user=user)
                self.assertEqual(bk_views.config_search(search).status_code, 403)
                fake_bk.search_configs.assert_not_called()
                search.user = OperatorUser()
                fake_bk.search_configs.return_value = {"matched": 1, "in_newest": 0, "query": "private-term"}
                with mock.patch.object(bk_views, "parse_json", return_value={"q": "private-term"}):
                    self.assertEqual(bk_views.config_search(search).status_code, 200)
                    fake_bk.search_configs.assert_called_once_with("private-term", True)
                    self.assertNotIn("private-term", str(bk_views.record_audit.call_args))
                search.method = "GET"
                self.assertEqual(bk_views.config_search(search).status_code, 405)

                req_operator = SimpleNamespace(method="GET", path="/api/backups/sw1/a.txt", GET={}, user=OperatorUser())
                resp_operator = bk_views.backup_file(req_operator, "sw1", "a.txt")
                self.assertEqual(resp_operator.status_code, 200)
                self.assertEqual(resp_operator.body, "full-test-config")
                self.assertEqual(fake_bk.text.call_args_list, [
                    mock.call("sw1", "a.txt", False), mock.call("sw1", "a.txt", False),
                ])
                anonymous = ViewerUser()
                anonymous.is_authenticated = False
                req_anon = SimpleNamespace(method="GET", path="/api/backups/sw1/a.txt", GET={}, user=anonymous)
                self.assertEqual(bk_views.backup_file(req_anon, "sw1", "a.txt").status_code, 401)
                req_delete = SimpleNamespace(method="DELETE", path="/api/backups/sw1/a.txt", GET={}, user=user)
                self.assertEqual(bk_views.backup_file(req_delete, "sw1", "a.txt").status_code, 403)
                fake_bk.delete_version.assert_not_called()

                req_dl = SimpleNamespace(method="GET", path="/api/backups/sw1/a.txt", GET={"download": "1"}, user=user)
                resp_dl = bk_views.backup_file(req_dl, "sw1", "a.txt")
                self.assertEqual(resp_dl.status_code, 403)
                fake_bk.download.assert_not_called()
                fake_bk.download.return_value = ("text", "a.txt", "masked-config")
                req_op_dl = SimpleNamespace(method="GET", path="/api/backups/sw1/a.txt", GET={"download": "1"}, user=OperatorUser())
                resp_op_dl = bk_views.backup_file(req_op_dl, "sw1", "a.txt")
                self.assertEqual(resp_op_dl.status_code, 200)
                self.assertEqual(resp_op_dl.body, "masked-config")
                fake_bk.download.assert_called_once_with("sw1", "a.txt", True)
                req_zip = SimpleNamespace(method="POST", path="/api/backups/download", GET={}, user=user)
                self.assertEqual(bk_views.download_selected(req_zip).status_code, 403)

                req_dl_all = SimpleNamespace(method="GET", path="/api/download-all", GET={}, user=user)
                self.assertEqual(bk_views.download_all(req_dl_all).status_code, 403)

                # Both ZIP endpoints share slots through transfer, not just generation.
                from io import BytesIO
                from threading import BoundedSemaphore
                from core.exceptions import ApiError
                with mock.patch.object(bk_views, "_ZIP_SEM", BoundedSemaphore(2)):
                    req_dl_all.user = OperatorUser()
                    req_zip.user = OperatorUser()
                    first = BytesIO(b"first")
                    second = BytesIO(b"second")
                    fake_bk.zip_all.return_value = (first, 1)
                    fake_bk.zip_selected.return_value = (second, 1)
                    a = bk_views.download_all(req_dl_all)
                    with mock.patch.object(bk_views, "parse_json", return_value={"names": ["sw1"], "all": False}):
                        b = bk_views.download_selected(req_zip)
                    self.assertEqual(a.body.read(), b"first")
                    self.assertEqual(b.body.read(), b"second")
                    self.assertEqual(bk_views.download_all(req_dl_all).status_code, 503)
                    fake_bk.zip_all.assert_called_once_with(True)
                    a.body.close()
                    a.body.close()
                    self.assertTrue(first.closed)
                    fake_bk.zip_all.side_effect = ApiError(409, "unreadable")
                    self.assertEqual(bk_views.download_all(req_dl_all).status_code, 409)
                    fake_bk.zip_all.side_effect = None
                    third = BytesIO(b"third")
                    fake_bk.zip_all.return_value = (third, 1)
                    with mock.patch.object(bk_views, "record_audit", side_effect=ApiError(409, "audit failed")):
                        self.assertEqual(bk_views.download_all(req_dl_all).status_code, 409)
                    self.assertTrue(third.closed)
                    fourth = BytesIO(b"fourth")
                    fake_bk.zip_all.return_value = (fourth, 1)
                    c = bk_views.download_all(req_dl_all)
                    self.assertEqual(c.status_code, 200)
                    self.assertEqual(bk_views.download_all(req_dl_all).status_code, 503)
                    c.body.close()
                    b.body.close()
                    self.assertTrue(second.closed)
                    self.assertTrue(fourth.closed)

                req_live = SimpleNamespace(method="GET", path="/api/snmp/devices/15/live", GET={"fresh": "1"}, user=user)
                resp_live = snmp_views.device_live(req_live, 15)
                self.assertEqual(resp_live.status_code, 200)
                fake_snmp.live_device.assert_called_once_with(15, fresh=True)
            finally:
                for mod in ("core.api", "presentation.backups.views", "presentation.snmp.views"):
                    sys.modules.pop(mod, None)


if __name__ == "__main__":
    unittest.main()
