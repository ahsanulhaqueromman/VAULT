"""Per-device collection pause, real ORM and no network device connections."""
import json
from unittest.mock import patch

from django.test import RequestFactory, TestCase
from django.utils import timezone

from config import container
from core.exceptions import ApiError
from infrastructure.accounts.models import User
from infrastructure.backups.models import BackupJob
from infrastructure.backups.services import backup_device, start_manual_backup
from infrastructure.devices import queries
from infrastructure.devices.models import Device, Replacement
from infrastructure.devices.operations import dispatch_replacement
from infrastructure.scheduling.selectors import get_id_list
from infrastructure.scheduling.services import change_backup_tick, put_settings, scheduler_tick, update_retry_queue
from infrastructure.shared.secret_box import FernetSecretBox
from infrastructure.snmp.models import DeviceSnmp, SnmpProfile
from presentation.devices import views


class BackupToggleTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.user = User.objects.create(username="operator", role="operator")
        self.device = Device.objects.create(ip="192.0.2.1", name="paused", device_type="cisco_ios",
                                            backup_enabled=False, last_status="FAILED", last_run=timezone.now())
        self.other = Device.objects.create(ip="192.0.2.2", name="active", device_type="cisco_ios")
        self.profile = SnmpProfile.objects.create(name="monitoring", community=FernetSecretBox().encrypt("synthetic"))
        self.snmp = DeviceSnmp.objects.create(device=self.device, profile=self.profile, model_name="test",
                                             serial_number="SN123", last_status="OK")
        worker = patch("infrastructure.backups.backup_jobs.threading.Thread")
        self.thread = worker.start()
        self.addCleanup(worker.stop)

    def request(self, body, user=None):
        req = self.factory.post(f"/api/devices/{self.device.id}/backup-enabled", body, content_type="application/json")
        req.user = user or self.user
        return views.backup_enabled(req, self.device.id)

    def test_pause_is_independent_of_snmp_and_preserves_backup_history(self):
        self.device.backup_enabled = True
        self.device.save(update_fields=["backup_enabled"])
        last_run = self.device.last_run
        response = self.request({"enabled": False})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.content)["backup"], "paused")
        self.device.refresh_from_db()
        self.snmp.refresh_from_db()
        self.assertFalse(self.device.backup_enabled)
        self.assertTrue(self.snmp.enabled)
        self.assertEqual((self.snmp.profile_id, self.snmp.serial_number), (self.profile.id, "SN123"))
        self.assertEqual((self.device.last_status, self.device.last_run), ("FAILED", last_run))
        self.assertIn(self.device.id, [pk for pk, _ in container.snmp().due_targets()])
        self.assertFalse(queries.failing_devices())
        self.assertFalse(BackupJob.objects.exists())
        self.thread.assert_not_called()
        bad = self.request({"enabled": "false"})
        self.assertEqual(bad.status_code, 400)
        viewer = User.objects.create(username="reader", role="viewer")
        self.assertEqual(self.request({"enabled": True}, viewer).status_code, 403)
        reply = json.loads(self.request({"enabled": True}).content)
        self.assertEqual(reply["backup"], "started")
        self.assertEqual(BackupJob.objects.get(pk=reply["job"]).device_ids, [self.device.id])

    def test_manual_selected_all_force_and_stale_worker_cannot_backup_paused(self):
        with self.assertRaises(ApiError):
            start_manual_backup([self.device.id], True, "test")
        job, count = start_manual_backup([], False, "test")
        self.assertEqual(count, 1)
        self.assertEqual(BackupJob.objects.get(pk=job).device_ids, [self.other.id])
        stale = queries.get_device(self.device.id)
        stale.backup_enabled = True  # queued before the operator changed the flag
        with patch("infrastructure.backups.ssh_client.fetch_config") as ssh:
            result = backup_device(stale, reason="manual-force")
        self.assertEqual(result["status"], "CANCELLED")
        ssh.assert_not_called()
        self.device.refresh_from_db()
        self.assertEqual(self.device.last_status, "FAILED")

    def test_scheduled_rollout_and_queued_backups_skip_paused_device(self):
        with patch("infrastructure.scheduling.services.is_due", return_value=True):
            scheduler_tick()
        self.assertEqual(BackupJob.objects.get().device_ids, [self.other.id])
        BackupJob.objects.update(finished=True)
        put_settings({"initial_backup_pending": "1"})
        scheduler_tick()
        self.assertEqual(BackupJob.objects.order_by("-created").first().device_ids, [self.other.id])
        BackupJob.objects.update(finished=True)
        put_settings({"queued_backup_device_ids": json.dumps([self.device.id, self.other.id])})
        scheduler_tick()
        self.assertEqual(BackupJob.objects.order_by("-created").first().device_ids, [self.other.id])
        self.assertEqual(get_id_list("queued_backup_device_ids"), [])

    def test_retry_and_change_backup_skip_paused_device(self):
        put_settings({"pending_backup_device_ids": json.dumps([self.device.id]),
                      "pending_retry_after": "0"})
        self.assertEqual(update_retry_queue([], [self.device.id]), set())
        self.assertEqual(get_id_list("pending_backup_device_ids"), [])
        put_settings({"change_backup": "1"})
        current = timezone.now()
        with patch("infrastructure.commandlog.store.DjangoSessionLogStore.last_changes", return_value={self.device.ip: True}), \
             patch("infrastructure.commandlog.store.DjangoSessionLogStore.change_state",
                   return_value=({self.device.ip: [current], self.other.ip: [current]}, {}, set())), \
             patch("infrastructure.backups.selectors.newest_good_backups", return_value={}), \
             patch("domain.scheduling.rules.change_backups_due", return_value=[self.device.ip, self.other.ip]):
            change_backup_tick()
        self.assertEqual(BackupJob.objects.get().device_ids, [self.other.id])

    def test_snmp_replacement_reports_paused_not_failed(self):
        event = Replacement.objects.create(device=self.device, ip=self.device.ip, previous="A", current="B")
        with patch("core.alerts.send_alert"):
            dispatch_replacement(event.id)
        event.refresh_from_db()
        self.assertEqual(event.dispatch, "paused")
        self.assertFalse(BackupJob.objects.exists())
