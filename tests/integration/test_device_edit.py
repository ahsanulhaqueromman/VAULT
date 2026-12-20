"""Exercise the inventory HTTP endpoints and job queue without connecting to a network device."""
import json
from unittest.mock import patch

from django.test import RequestFactory, TestCase
from django.utils import timezone

from config import container
from domain.shared.errors import Conflict
from infrastructure.accounts.models import User
from infrastructure.backups.models import BackupJob
from infrastructure.backups.services import commit_result, record_failure
from infrastructure.commandlog.models import HardwareAlarm
from infrastructure.devices.models import Device
from infrastructure.scheduling.selectors import get_id_list
from infrastructure.scheduling.services import scheduler_tick
from infrastructure.snmp.models import DeviceSnmp, SnmpProfile
from presentation.devices import views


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
