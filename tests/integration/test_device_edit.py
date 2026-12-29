"""Exercise the inventory HTTP endpoints and job queue without connecting to a network device."""
import json
from unittest.mock import patch

from django.test import RequestFactory, TestCase, override_settings
from django.utils import timezone

from config import container
from domain.racks.rules import MAX_ITEM_PORTS
from domain.shared.errors import Conflict
from domain.snmp.entities import SnmpSnapshot
from infrastructure.accounts.models import User
from infrastructure.backups.models import BackupJob
from infrastructure.backups.services import commit_result, record_failure
from infrastructure.commandlog.models import HardwareAlarm
from infrastructure.devices.models import Device
from infrastructure.racks.models import Rack, RackItem
from infrastructure.scheduling.selectors import get_id_list
from infrastructure.scheduling.services import scheduler_tick
from infrastructure.snmp.models import DeviceSnmp, SnmpProfile
from presentation.devices import views
from presentation.snmp.views import sync_rack


class DeviceEditTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.user = User.objects.create(username="editor", role="operator")
        self.device = Device.objects.create(ip="10.0.0.1", name="core", device_type="cisco_ios",
                                            last_status="SUCCESS", last_run=timezone.now())
        self.profile = SnmpProfile.objects.create(name="office", community="test")
        self.snmp = DeviceSnmp.objects.create(device=self.device, profile=self.profile, model_name="old",
                                             serial_number="serial", last_status="OK", psu_alert_open=True)
        worker = patch("infrastructure.backups.backup_jobs.threading.Thread")
        self.thread = worker.start()
        self.addCleanup(worker.stop)

    def edit(self, status=200, **changes):
        data = {"ip": self.device.ip, "name": "edited", "device_type": "cisco_ios", **changes}
        req = self.factory.put(f"/api/devices/{self.device.pk}", data, content_type="application/json")
        req.user = self.user
        response = views.device_detail(req, self.device.pk)
        self.assertEqual(response.status_code, status, response.content)
        return json.loads(response.content)

    def test_save_dispatches_one_job_for_the_edited_device(self):
        reply = self.edit()
        self.assertEqual(reply["backup"], "started")
        job = BackupJob.objects.get(pk=reply["job"])
        self.assertEqual((job.reason, job.started_by, job.device_ids), ("device-edited", "editor", [self.device.pk]))
        self.thread.return_value.start.assert_called_once()
        self.assertEqual(self.thread.call_args.kwargs["args"][1][0].name, "edited")
        self.snmp.refresh_from_db()
        self.assertEqual((self.snmp.profile_id, self.snmp.model_name), (self.profile.pk, "old"))

    def test_failed_edit_does_not_dispatch_or_clear_data(self):
        self.edit(status=400, snmp_profile_id=99999)
        self.edit(status=400, ip="")
        self.assertFalse(BackupJob.objects.exists())
        self.thread.assert_not_called()
        self.device.refresh_from_db()
        self.assertEqual(self.device.name, "core")

    def test_dispatch_failure_reports_that_the_edit_was_saved(self):
        with patch.object(container.devices().initial_backup, "start", side_effect=RuntimeError("unavailable")):
            with self.assertLogs("dbms", level="ERROR"):
                reply = self.edit()
        self.assertEqual(reply, {"ok": True, "backup": "failed", "job": None})
        self.device.refresh_from_db()
        self.assertEqual(self.device.name, "edited")

    def test_busy_job_coalesces_edits_and_scheduler_uses_latest_settings(self):
        running = BackupJob.objects.create(pk="active", total=1)
        self.assertEqual(self.edit()["backup"], "queued")
        self.assertEqual(self.edit(name="latest")["backup"], "queued")
        self.assertEqual(get_id_list("queued_backup_device_ids"), [self.device.pk])
        self.thread.assert_not_called()
        running.finished = True
        running.save()
        scheduler_tick()
        self.thread.return_value.start.assert_called_once()
        self.assertEqual(self.thread.call_args.kwargs["args"][1][0].name, "latest")
        self.assertEqual(get_id_list("queued_backup_device_ids"), [])

    def test_settings_save_does_not_roll_back_a_new_poll_or_acknowledgement(self):
        uc = container.snmp()
        save = uc.repo.save_device_snmp
        now = timezone.now()

        def poll_then_save(cfg, **kwargs):
            DeviceSnmp.objects.filter(device=self.device).update(
                sys_name="new", last_poll_at=now, reboot_detected_at=now, reboot_ack_at=now,
                cpu_percent=96, cpu_alert_open=True)
            return save(cfg, **kwargs)

        with patch.object(uc.repo, "save_device_snmp", side_effect=poll_then_save):
            result = uc.update_device_snmp(self.device.pk, {"port_override": 2161, "enabled": True})
        self.snmp.refresh_from_db()
        for row in (self.snmp, result):
            self.assertEqual((row.port_override, row.sys_name, row.last_poll_at), (2161, "new", now))
            self.assertEqual((row.cpu_percent, row.cpu_alert_open, row.reboot_ack_at), (96, True, now))

    def test_disabling_snmp_acknowledges_open_reboot_and_keeps_readings(self):
        DeviceSnmp.objects.filter(pk=self.snmp.pk).update(reboot_detected_at=timezone.now())
        result = container.snmp().update_device_snmp(self.device.pk, {"enabled": False})
        self.assertFalse(result.enabled)
        self.assertFalse(result.psu_alert_open)
        self.assertFalse(result.reboot_open)
        self.assertEqual(result.model_name, "old")

    def test_late_poll_does_not_undo_operator_changes(self):
        uc = container.snmp()
        save = uc.repo.save_device_snmp
        for enabled, snapshot in ((True, None), (False, SnmpSnapshot(sys_name="stale"))):
            DeviceSnmp.objects.filter(device=self.device).update(enabled=True, profile=self.profile, port_override=None)

            def edit_then_save(cfg, **kwargs):
                DeviceSnmp.objects.filter(device=self.device).update(enabled=enabled, profile=None, port_override=2161)
                return save(cfg, **kwargs)

            with patch.object(uc.repo, "save_device_snmp", side_effect=edit_then_save):
                result = uc.record_poll_result(self.device.pk, snapshot=snapshot, error="timeout", expected_ip=self.device.ip)
            self.snmp.refresh_from_db()
            self.assertEqual((result.enabled, result.profile_id, result.port_override), (enabled, None, 2161))
            self.assertEqual((self.snmp.enabled, self.snmp.profile_id, self.snmp.port_override), (enabled, None, 2161))
            self.assertEqual(self.snmp.last_status, "FAILED")
            self.assertNotEqual(self.snmp.sys_name, "stale")

    @override_settings(ALLOWED_DEVICE_NETWORKS=["10.0.0.0/24"])
    def test_old_ip_results_cannot_repopulate_the_new_address(self):
        old = container.devices().get(self.device.pk)
        self.edit(ip="10.0.0.2")
        commit_result(old, "old-host", "SUCCESS", "late result")
        record_failure(old, "old-host", "late failure")
        with self.assertRaises(Conflict):
            container.snmp().record_poll_result(old.id, error="timeout", expected_ip=old.ip)
        self.device.refresh_from_db()
        self.snmp.refresh_from_db()
        self.assertEqual((self.device.name, self.device.last_status, self.device.last_run), ("edited", "", None))
        self.assertEqual((self.snmp.model_name, self.snmp.last_status, self.snmp.psu_alert_open), ("", "", False))
        self.assertEqual(self.snmp.profile_id, self.profile.pk)

    def test_same_ip_replacement_preserves_identity_and_resets_snapshot(self):
        reply = self.edit(hardware_replaced=True)
        self.assertEqual(reply["backup"], "started")
        self.device.refresh_from_db()
        self.snmp.refresh_from_db()
        self.assertEqual((self.device.ip, self.device.last_status), ("10.0.0.1", ""))
        self.assertEqual((self.snmp.serial_number, self.snmp.profile_id), ("", self.profile.pk))

    def test_viewer_detail_uses_one_device_and_only_returns_header_fields(self):
        req = self.factory.get(f"/api/devices/{self.device.pk}")
        req.user = User.objects.create(username="reader", role="viewer")
        with patch.object(container.devices(), "list_by_ip") as fetch_all:
            response = views.device_detail(req, self.device.pk)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(json.loads(response.content), {
                "id": self.device.pk, "ip": self.device.ip, "name": "core",
                "device_type": "cisco_ios", "last_status": "SUCCESS", "backup_enabled": True,
            })
            self.assertEqual(views.device_detail(req, self.device.pk + 1).status_code, 404)
            fetch_all.assert_not_called()

    def test_inventory_only_fetches_details_for_the_visible_page(self):
        others = Device.objects.bulk_create([
            Device(ip=f"10.0.0.{i}", name="branch", username="noc", device_type="cisco_ios",
                   created_by=self.user, password="stored", last_status="FAILED")
            for i in range(20, 1, -1)
        ])
        uc = container.devices()
        with patch.object(uc.pings, "latest", return_value={}), \
                patch.object(uc.repo, "list_all", wraps=uc.repo.list_all) as details:
            page = uc.inventory_page(page=2, size=10, q="NOC", sort="name")
            expected = [d.id for d in reversed(others)][10:]
            self.assertEqual([d.id for d in page["rows"]], expected)
            self.assertTrue(all(d.has_password and d.created_by_name == "editor" for d in page["rows"]))
            details.assert_called_once_with(ids=expected)
            result = uc.inventory_page(flt="failed", ids_only=True)
            self.assertEqual(result["ids"], [d.id for d in others])
            self.assertEqual(details.call_count, 1)

    def test_lightweight_device_queries_do_not_load_full_records(self):
        with patch.object(container.devices().repo, "list_all", side_effect=AssertionError):
            for query, expected in [
                ({"count_only": 1}, {"total": 1}),
                ({"compact": 1}, [{"id": self.device.id, "ip": self.device.ip, "name": "core",
                                   "device_type": "cisco_ios", "last_status": "SUCCESS"}]),
            ]:
                req = self.factory.get("/api/devices", query)
                req.user = self.user
                with self.assertNumQueries(1):
                    self.assertEqual(json.loads(views.devices(req).content), expected)

    def test_inventory_reports_partial_results_and_recovers(self):
        self.snmp.reboot_detected_at = timezone.now()
        self.snmp.save()
        HardwareAlarm.objects.create(device_ip=self.device.ip, kind="fan")
        req = self.factory.get("/api/devices", {"page": 1})
        req.user = self.user
        cases = [
            (container.snmp(), "open_health_alerts", "SNMP health", ["fan", "reboot"]),
            (container.snmp(), "open_reboots", "SNMP reboots", ["power", "fan"]),
            (container.session_log(), "hardware_alarms", "syslog", ["power", "reboot"]),
        ]
        with patch.object(container.devices().pings, "latest", return_value={}):
            for service, method, source, expected in cases:
                with self.subTest(source=source), patch.object(service, method, side_effect=RuntimeError("offline")):
                    with self.assertLogs("dbms", level="WARNING"):
                        data = json.loads(views.devices(req).content)
                    self.assertEqual(data["unavailable_alarm_sources"], [source])
                    self.assertEqual([a["kind"] for a in data["rows"][0]["hw_alarms"]], expected)
            data = json.loads(views.devices(req).content)
            self.assertNotIn("unavailable_alarm_sources", data)
            self.assertEqual(len(data["rows"][0]["hw_alarms"]), 3)

    def test_rack_sync_reports_the_limit_without_changing_snmp_count(self):
        item = RackItem.objects.create(rack=Rack.objects.create(name="A"), device=self.device, label="core")
        req = self.factory.post(f"/api/snmp/devices/{self.device.pk}/sync-rack")
        req.user = self.user
        for ports in (192, 48):
            self.snmp.port_count = ports
            self.snmp.save()
            reply = json.loads(sync_rack(req, self.device.pk).content)
            item.refresh_from_db()
            self.snmp.refresh_from_db()
            self.assertEqual(reply["updated"], 1)
            self.assertEqual(reply["rack_port_limit"], MAX_ITEM_PORTS)
            self.assertEqual(reply["port_count"], ports)
            self.assertEqual(self.snmp.port_count, ports)
            self.assertEqual(item.port_count, min(ports, MAX_ITEM_PORTS))

    def test_inventory_includes_alarms_beyond_first_500(self):
        now = timezone.now()
        self.snmp.reboot_detected_at = now
        self.snmp.save()
        HardwareAlarm.objects.create(device_ip=self.device.ip, kind="fan")
        others = Device.objects.bulk_create([
            Device(ip=f"10.1.{i // 250}.{i % 250 + 1}", device_type="cisco_ios") for i in range(500)
        ])
        DeviceSnmp.objects.bulk_create([
            DeviceSnmp(device=d, psu_alert_open=True, cpu_percent=90, reboot_detected_at=timezone.now())
            for d in others
        ])
        HardwareAlarm.objects.bulk_create([HardwareAlarm(device_ip=d.ip, kind="fan") for d in others])
        req = self.factory.get("/api/devices", {"page": 1, "q": "core"})
        req.user = self.user
        with patch.object(container.devices().pings, "latest", return_value={}):
            response = views.devices(req)
        self.assertEqual(response.status_code, 200)
        row = json.loads(response.content)["rows"][0]
        self.assertEqual([alarm["kind"] for alarm in row["hw_alarms"]], ["power", "fan", "reboot"])
