"""PostgreSQL paging of directory, history and disk-backed list views."""
from datetime import timedelta
from unittest.mock import patch

from django.db import connection
from django.test import TestCase, override_settings
from django.utils import timezone

from infrastructure.accounts.models import User
from infrastructure.audit.models import AuditEvent
from infrastructure.backups.models import BackupJob, BackupLog
from infrastructure.devices.models import Device
from infrastructure.racks.models import Rack, RackItem
from infrastructure.radius import selectors


class TablePagingTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user(username="pager", role="admin"))

    def page(self, path, page=2, size=10, **extra):
        response = self.client.get("/api/" + path, {"page": page, "size": size, **extra}, secure=True)
        self.assertEqual(response.status_code, 200, response.content[:200])
        return response.json()

    def test_live_port_window_keeps_snapshot_order_with_skipped_ports(self):
        from infrastructure.snmp.repositories import DjangoSnmpRepository

        window = DjangoSnmpRepository().live_port_window
        self.assertEqual(window([], 1, 10), (0, []))
        self.assertEqual(window([False] * 100, 20, 50), (0, []))
        eligible = [i % 2 == 0 for i in range(225)]
        self.assertEqual(window(eligible, 2, 50), (113, list(range(100, 200, 2))))
        self.assertEqual(window(eligible, 999, 100), (113, list(range(200, 225, 2))))

    def test_logs_signins_and_jobs(self):
        BackupLog.objects.bulk_create([BackupLog(name=str(i), status="FAILED", ip="192.0.2.1") for i in range(2002)])
        result = self.page("logs", page=201, status="FAILED")
        self.assertEqual([r["name"] for r in result["rows"]], ["1", "0"])
        BackupLog.objects.create(name="=formula", status="FAILED", ip="192.0.2.2")
        BackupLog.objects.create(name="not included", status="SUCCESS", ip="192.0.2.2")
        csv = self.client.get("/api/logs", {"status": "FAILED", "format": "csv"}, secure=True)
        lines = b"".join(csv.streaming_content).decode("utf-8-sig").splitlines()
        self.assertEqual(len(lines), 2004)
        self.assertIn("'=formula", lines[1])
        self.assertIn(",0,192.0.2.1,FAILED,", lines[-1])
        AuditEvent.objects.bulk_create([AuditEvent(action="login.failed", target=f"user{i}") for i in range(1013)])
        history = self.page("users/signins", page=21, size=50, result="Failed")
        self.assertEqual(len(history["rows"]), 13)
        self.assertEqual(history["rows"][-1]["account"], "user0")
        BackupJob.objects.bulk_create([BackupJob(id=str(i), total=1, finished=True) for i in range(201)])
        devices = Device.objects.bulk_create([Device(ip=f"192.0.2.{i}", name=f"R{i:02d}") for i in range(1,14)])
        with patch("infrastructure.backups.selectors.scheduling.get_id_list", return_value=[d.pk for d in devices]):
            history = self.page("jobs/history", page=3, size=100, retry_page=2, retry_size=10)
        self.assertEqual(len(history["jobs"]), 1)
        self.assertEqual(history["pagination"]["total"], 201)
        self.assertEqual([r["name"] for r in history["retry_queue"]], ["R11", "R12", "R13"])
        for path in ("jobs/history", "logs", "users/signins", "audit", "racks", "backups", "reports/changes"):
            self.assertEqual(self.client.get("/api/"+path, {"size": 9999}, secure=True).status_code, 400)

    def test_directory_and_backup_pages(self):
        Device.objects.bulk_create([Device(ip=f"192.0.2.{i}", name=f"R{i:02d}") for i in range(1,14)])
        for i in range(13):
            rack = Rack.objects.create(name=f"Cabinet {i:02d}", site=f"Site {i:02d}")
            RackItem.objects.create(rack=rack, label=f"Switch {i:02d}", start_u=1)
        for view in ("capacity", "sites", "racks", "mounted", "unracked"):
            result = self.page("racks", view=view)
            self.assertEqual(result["pagination"]["total"], 13)
            if view == "mounted":
                self.assertEqual(sum(len(r["items"]) for r in result["racks"]), 3)
            elif view == "unracked":
                self.assertEqual(len(result["devices"]), 3)
            else:
                self.assertEqual(len(result["racks"]), 3)
        device = Device.objects.get(name="R01")
        RackItem.objects.filter(label__in=["Switch 01", "Switch 02"]).update(device=device)
        summary = self.page("racks", view="mounted")["summary"]
        self.assertEqual((summary["linked_units"], summary["linked_devices"], summary["importable"]), (2, 1, 12))
        self.assertEqual(self.page("racks", view="mounted", q="Switch 11")["pagination"]["total"], 1)
        self.assertEqual(self.page("racks", view="unracked", q="R13")["pagination"]["total"], 1)
        self.assertEqual(self.page("racks", view="capacity", tier="crit")["pagination"]["total"], 0)
        with patch("infrastructure.backups.selectors.storage.summaries", return_value=[]):
            self.assertEqual(len(self.page("backups")["rows"]), 3)
            self.assertEqual(self.page("backups", q="192.0.2.13")["rows"][0]["name"], "R13")
        folders = [dict(name=f"R{i:02d}", count=1, latest={"time": "2026-11-30"}) for i in range(1, 14)]
        with patch("infrastructure.backups.selectors.storage.summaries", return_value=folders):
            self.assertEqual(len(self.page("backups", q="2026-11", names=1)["names"]), 13)
            self.assertEqual(self.page("backups", q="192.0.2.13", names=1)["names"], ["R13"])
        from infrastructure.backups.selectors import folder_page
        from domain.shared.pagination import PageRequest
        rows = [dict(device="R01", name="R01", device_id=device.pk)]
        self.assertEqual(folder_page(rows, PageRequest(1, 10), "r01 192.0", report=True)[0], rows)
        self.assertEqual(folder_page(rows, PageRequest(1, 10), "r01 192.0")[0], [])
        with patch("infrastructure.backups.change_reports.storage.device_folders", return_value=[]):
            self.assertEqual(self.page("reports/changes", months=1)["pagination"]["total"], 0)

    @override_settings(DATABASE_ROUTERS=[])
    def test_radius_and_panel_interleave_with_tied_times(self):
        now = timezone.now()
        with connection.cursor() as c:
            c.execute("""CREATE TEMP TABLE radius_auditlog(id bigserial, created_at timestamptz,
                         actor text, action text, target text, detail text, ip inet) ON COMMIT DROP""")
            c.execute("""INSERT INTO radius_auditlog(created_at, actor, action, target, detail, ip)
                         SELECT %s::timestamptz - n*interval '1 second', 'admin', 'edit', n::text, '', NULL
                         FROM generate_series(0,25) n""", [now])
        AuditEvent.objects.bulk_create([AuditEvent(ts=now-timedelta(seconds=i), action="edit", target=str(i))
                                        for i in range(26)])
        rows = [r for n in range(1,7) for r in self.page("audit", page=n)["rows"]]
        self.assertEqual([(r["area"], r["target"]) for r in rows],
                         [(area, str(i)) for i in range(26) for area in ("Panel", "RADIUS")])

    @override_settings(DATABASE_ROUTERS=[])
    def test_radius_directory_filter_and_totals(self):
        with connection.cursor() as c:
            for table, columns in (
                ("radcheck", "username text, attribute text, value text"),
                ("radusergroup", "username text, groupname text, priority int"),
                ("dbms_user_nas", "username text, nasname text"),
                ("dbms_user_grant", "username text, kind text, value text"),
                ("dbms_nas_role", "nasname text, role text"),
                ("nas", "shortname text, nasname text, type text, secret text, description text"),
            ):
                c.execute(f"CREATE TEMP TABLE {table}(id bigserial, {columns}) ON COMMIT DROP")
            c.execute("""INSERT INTO radcheck(username,attribute)
                         SELECT 'user'||n, 'Crypt-Password' FROM generate_series(1,13) n""")
            c.execute("INSERT INTO radusergroup(username,groupname,priority) SELECT username,'read-only',1 FROM radcheck")
            c.execute("""INSERT INTO nas(shortname,nasname,type,secret)
                         SELECT 'r'||n,'192.0.2.'||n,'cisco','hidden' FROM generate_series(1,13) n""")
            c.execute("INSERT INTO dbms_nas_role(nasname,role) VALUES ('192.0.2.1','Core router')")
        with patch.object(selectors, "limit_diagnostic", return_value=("checked", [])), \
                patch.object(selectors, "deactivation_diagnostic", return_value=("checked", [])):
            result = self.page("radius/users", level="read-only")
            self.assertEqual(result["pagination"]["levels"], {"read-only": 13})
            self.assertEqual(len(result["users"]), 3)
        with patch("infrastructure.radius.services.reload_permission_ok", return_value=False):
            for term in ("r1 192.0.2.1", "Cisco Core", "192.0.2.1 Cisco Core router"):
                filtered = self.page("radius/nas", q=term)
                self.assertEqual([r["name"] for r in filtered["devices"]], ["r1"])
            nas = self.page("radius/nas", q="192.0.2.")
            self.assertEqual(len(nas["devices"]), 3)
            self.assertNotIn("secret", nas["devices"][0])
