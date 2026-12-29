"""Crash recovery never marks a job finished without durably recording its retry queue."""
from datetime import timedelta
from unittest.mock import patch

from django.db import OperationalError, connection
from django.test import TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from infrastructure.backups import backup_jobs, selectors
from infrastructure.backups.models import BackupJob
from infrastructure.audit.models import AuditEvent
from infrastructure.scheduling.selectors import get_id_list, get_setting, retry_info
from infrastructure.devices.models import Device
from infrastructure.scheduling.services import put_settings, scheduler_tick, update_retry_queue


class BackupRecoveryTests(TransactionTestCase):
    def test_status_polls_only_load_results_after_completion(self):
        job = BackupJob.objects.create(id="live0001", total=2, done=1, device_ids=[11, 12],
                                       results=[{"device_id": 11, "status": "SUCCESS"}])
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(backup_jobs.running_job()["job"], job.pk)
            self.assertEqual(selectors.job_progress(job.pk)["results"], [])
        for query in queries:
            self.assertNotIn('"results"', query["sql"])
            self.assertNotIn('"device_ids"', query["sql"])
        BackupJob.objects.filter(pk=job.pk).update(finished=True)
        self.assertEqual(selectors.job_progress(job.pk)["results"], job.results)

    def test_retry_count_matches_queue_excluding_paused_and_deleted_devices(self):
        active = Device.objects.create(ip="192.0.2.1", device_type="cisco_ios")
        paused = Device.objects.create(ip="192.0.2.2", device_type="cisco_ios", backup_enabled=False)
        put_settings({"pending_backup_device_ids": f"[{active.pk}, {paused.pk}, {paused.pk + 1}]"})
        self.assertEqual(selectors.retry_count(), 1)
        self.assertEqual(selectors.retry_count(), len(selectors.retry_queue()))

    def new_job(self, job_id="dead0001"):
        row = BackupJob.objects.create(id=job_id, total=2, device_ids=[11, 12],
                                       results=[{"device_id": 11, "status": "SUCCESS"}], done=1)
        BackupJob.objects.filter(pk=row.pk).update(created=timezone.now()-timedelta(minutes=10))
        return row

    def pending(self):
        return get_id_list("pending_backup_device_ids")

    def fail_after_queue_write(self, *args, **kwargs):
        update_retry_queue(*args, **kwargs)
        raise OperationalError("Simulated database loss before commit")

    def test_other_jobs_do_not_postpone_offline_retries(self):
        device = Device.objects.create(ip="192.0.2.8", name="switch", device_type="cisco_ios")
        with self.settings(RECONNECT_RETRY_SECONDS=60), patch("infrastructure.scheduling.services.time") as clock, \
                patch("infrastructure.monitoring.services.ping_many", return_value=[{"up": False}]) as ping:
            clock.time.return_value = 1000
            update_retry_queue([{"device_id": device.pk, "status": "FAILED", "failure": "offline"}])
            for elapsed in (30, 60, 90, 120):
                clock.time.return_value = 1000 + elapsed
                update_retry_queue([{"device_id": device.pk + 1, "status": "SUCCESS"}])
                scheduler_tick()
                self.assertEqual(ping.call_count, elapsed // 60)
            self.assertEqual(float(get_setting("pending_retry_after")), 1180)
            ping.assert_called_with([device.ip], recheck=False)

    def test_stale_recovery_rolls_back_job_and_queue_together_then_retries(self):
        job = self.new_job()
        with patch.object(backup_jobs, "update_retry_queue", side_effect=self.fail_after_queue_write):
            backup_jobs.close_stale_jobs()
        job.refresh_from_db()
        self.assertFalse(job.finished)
        self.assertNotIn(12, self.pending())
        self.assertNotIn("12", retry_info())
        self.assertNotEqual(get_setting(backup_jobs._CANCEL_KEY), job.pk)

        backup_jobs.close_stale_jobs()
        job.refresh_from_db()
        self.assertTrue(job.finished)
        self.assertEqual(job.done, 1)
        self.assertIn(12, self.pending())
        self.assertNotIn(11, self.pending())
        self.assertEqual(get_setting(backup_jobs._CANCEL_KEY), job.pk)

    def test_normal_completion_rolls_back_queue_then_commits_once(self):
        job = self.new_job()
        results = [{"device_id": 11, "status": "SUCCESS"},
                   {"device_id": 12, "status": "FAILED", "failure": "transient", "message": "Timeout"}]
        with patch.object(backup_jobs, "update_retry_queue", side_effect=self.fail_after_queue_write):
            with self.assertRaises(OperationalError):
                backup_jobs._finish_job(job.pk, results, [11, 12])
        job.refresh_from_db()
        self.assertFalse(job.finished)
        self.assertNotIn("12", retry_info())

        self.assertIsNotNone(backup_jobs._finish_job(job.pk, results, [11, 12]))
        job.refresh_from_db()
        self.assertTrue(job.finished)
        self.assertEqual(job.results, results)
        self.assertEqual(retry_info()["12"]["n"], 1)
        self.assertIsNone(backup_jobs._finish_job(job.pk, results, [11, 12]))
        self.assertEqual(retry_info()["12"]["n"], 1)
        self.assertFalse(backup_jobs._update_job(job.pk, results=[], done=0))
        job.refresh_from_db()
        self.assertEqual(job.results, results)

    def test_stale_cancel_respects_operator_stop(self):
        job = self.new_job()
        put_settings({backup_jobs._CANCEL_KEY: job.pk})
        backup_jobs.close_stale_jobs()
        job.refresh_from_db()
        self.assertTrue(job.finished)
        self.assertNotIn(12, self.pending())

    def test_explicit_stop_does_not_recover_unattempted_devices_as_crashed(self):
        for age in (65, 600):
            with self.subTest(age=age):
                job = self.new_job(str(age))
                BackupJob.objects.filter(pk=job.pk).update(created=timezone.now()-timedelta(seconds=age))
                self.assertEqual(backup_jobs.cancel_job(), job.pk)
                job.refresh_from_db()
                self.assertTrue(job.finished)
                self.assertEqual(get_setting(backup_jobs._CANCEL_KEY), job.pk)
                self.assertEqual(self.pending(), [])

    def test_failed_reconnect_probes_expire_even_after_auth_or_transient_failure(self):
        devices = [Device.objects.create(ip=f"192.0.2.{i}", device_type="cisco_ios") for i in (1, 2)]
        with self.settings(RETRY_MAX_DAYS=7), patch("infrastructure.scheduling.services.time") as clock, \
                patch("infrastructure.monitoring.services.ping_many", return_value=[{"up": False}] * 2), \
                patch("infrastructure.scheduling.services._notify_expirations") as notify:
            clock.time.return_value = 1000
            update_retry_queue([{"device_id": d.pk, "status": "FAILED", "failure": k}
                                for d, k in zip(devices, ("transient", "auth"))])
            clock.time.return_value = 2000
            scheduler_tick()
            clock.time.return_value = 3000
            scheduler_tick()
            for d in devices:
                self.assertEqual(retry_info()[str(d.pk)]["offline_since"], 2000)
            clock.time.return_value = 2000 + 7 * 86400 + 1
            scheduler_tick()
            self.assertEqual(self.pending(), [])
            self.assertEqual(retry_info(), {})
            self.assertEqual(AuditEvent.objects.filter(action="backup.retry_expired").count(), 2)
            notify.assert_called_once()

    def test_lost_ping_does_not_reset_auth_retry_budget_or_restore_completed_work(self):
        device = Device.objects.create(ip="192.0.2.10", device_type="cisco_ios")
        failure = {"device_id": device.pk, "status": "FAILED", "failure": "auth"}
        with patch("infrastructure.scheduling.services.time") as clock, \
                patch("infrastructure.monitoring.services.ping_many") as ping, \
                patch.object(backup_jobs, "start_job", return_value="retry"):
            clock.time.return_value = 1000
            update_retry_queue([failure])
            clock.time.return_value = 2000
            ping.return_value = [{"up": False}]
            scheduler_tick()
            clock.time.return_value = 3000
            ping.return_value = [{"up": True}]
            scheduler_tick()
            self.assertNotIn("offline_since", retry_info()[str(device.pk)])
            self.assertEqual(update_retry_queue([failure]), set())

            def finish_during_ping(*args, **kwargs):
                update_retry_queue([{"device_id": device.pk, "status": "SUCCESS"}])
                return [{"up": False}]

            update_retry_queue([failure])
            clock.time.return_value = 4000
            ping.side_effect = finish_during_ping
            scheduler_tick()
            self.assertEqual(retry_info(), {})

    def test_recovery_does_not_close_a_recent_job(self):
        job = self.new_job()
        backup_jobs._beat(job.pk)
        backup_jobs.close_stale_jobs()
        job.refresh_from_db()
        self.assertFalse(job.finished)
