"""Database-backed regression tests. No network calls, logins or keys are needed."""
import hashlib
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from infrastructure.backups import recovery, repositories, selectors, services
from infrastructure.backups.models import BackupLog, RecoveryPoint, Status
from infrastructure.devices.models import Device, Replacement


class SnapshotHealthTests(TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        override = self.settings(BACKUP_DIR=Path(self.temp.name))
        override.enable()
        self.addCleanup(override.disable)
        self.now = timezone.now()
        self.d = Device.objects.create(ip="192.0.2.7", name="edge", device_type="cisco_ios")
        self.path = repositories.device_folder("edge", create=True) / "edge_20250101_020000.txt"
        self.path.write_bytes(b"hostname edge\nend\n")
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.path.with_suffix(".txt.sha256").write_text(f"{digest}  {self.path.name}\n")

    def collect(self):
        return services.commit_result(self.d, "edge", Status.UNCHANGED, "unchanged", previous_file=self.path)

    def test_unknown_then_verified_then_deleted_with_history_intact(self):
        point = self.collect()
        self.assertEqual(selectors.recovery_points()[self.d.pk]["state"], "unknown")
        self.assertEqual(recovery.check(point), "verified")
        self.assertEqual(selectors.recovery_points()[self.d.pk]["state"], "verified")
        services.delete_version("edge", self.path.name)
        self.assertIn(self.d.ip, selectors.newest_good_backups())
        self.assertEqual(selectors.recovery_points()[self.d.pk]["state"], "missing")
        self.assertEqual(recovery.check(point), "unknown")  # stale optimistic write is discarded

    def test_corruption_is_discovered_without_a_new_collection(self):
        point = self.collect()
        recovery.check(point)
        self.path.write_bytes(b"unexpected different content")
        RecoveryPoint.objects.update(checked_at=self.now - timedelta(hours=1))
        recovery.recheck()
        self.assertEqual(selectors.recovery_points()[self.d.pk]["state"], "mismatch")

    def test_replacement_invalidates_previous_identity_even_after_failed_poll(self):
        point = self.collect()
        recovery.check(point)
        Replacement.objects.create(device=self.d, ip=self.d.ip, previous="old", current="new",
                                   detected_at=point.collected_at + timedelta(seconds=5))
        Device.objects.filter(pk=self.d.pk).update(last_status=Status.FAILED)
        self.assertNotIn(self.d.pk, selectors.recovery_points())

    def test_late_old_ip_does_not_overwrite_current_recovery_point(self):
        old = self.d
        Device.objects.filter(pk=old.pk).update(ip="192.0.2.8")
        current = Device.objects.get(pk=old.pk)
        point = services.commit_result(current, "edge", Status.UNCHANGED, "current", previous_file=self.path)
        self.assertIsNone(services.commit_result(old, "edge", Status.SUCCESS, "late old address", previous_file=self.path))
        self.assertIsNone(services.commit_result(old, "edge", Status.SUCCESS, "late without reference"))
        point.refresh_from_db()
        self.assertEqual((point.ip, point.file, point.state), (current.ip, self.path.name, "unknown"))
        current.refresh_from_db()
        self.assertEqual((current.ip, current.last_status), ("192.0.2.8", Status.UNCHANGED))
        self.assertEqual(BackupLog.objects.filter(ip=old.ip).count(), 2)

    def test_current_success_without_snapshot_reference_rolls_back(self):
        with self.assertRaises(services.SaveFailed):
            services.commit_result(self.d, "edge", Status.SUCCESS, "no reference")
        self.assertFalse(RecoveryPoint.objects.filter(device=self.d).exists())
        self.assertFalse(BackupLog.objects.filter(ip=self.d.ip).exists())

    def test_age_boundary_and_last_good_entry_survive_daily_cleanup(self):
        cutoff = self.now - timedelta(days=365)
        for ts, status in [(cutoff - timedelta(days=3), Status.SUCCESS),
                           (cutoff - timedelta(days=2), Status.UNCHANGED),
                           (cutoff - timedelta(days=1), Status.FAILED),
                           (cutoff, Status.FAILED), (self.now, Status.FAILED)]:
            BackupLog.objects.create(ip=self.d.ip, name="edge", status=status, ts=ts)
        with patch("infrastructure.scheduling.selectors.retention_months", return_value=12):
            self.assertEqual(services.prune_old_logs(self.now), 2)
        self.assertEqual(list(BackupLog.objects.order_by("ts").values_list("ts", flat=True)),
                         [cutoff - timedelta(days=2), cutoff, self.now])
