"""Database-backed regression tests. No network calls, logins or keys are needed."""
import hashlib
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from django.db import connection
from django.test import TestCase
from django.utils import timezone

from infrastructure.backups import change_reports, recovery, repositories, selectors, services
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

    def test_postgres_can_use_indexes_for_case_insensitive_ownership_checks(self):
        # Check index eligibility even on the tiny test tables. Do not assert a timing.
        with connection.cursor() as cur:
            cur.execute("SET LOCAL enable_seqscan = off")
        logs = BackupLog.objects.filter(name__iexact="EDGE").order_by()
        points = RecoveryPoint.objects.filter(folder__iexact="EDGE").order_by()
        self.assertIn("backuplog_upper_name_id", logs.explain())
        self.assertIn("recovery_upper_folder", points.explain())

    def test_duplicate_names_do_not_expose_another_devices_backup(self):
        other = Device.objects.create(ip="192.0.2.8", name="edge", device_type="cisco_ios")
        empty = {"device": None, "years": []}
        self.assertEqual(selectors.device_tree(other.pk), empty)
        BackupLog.objects.create(ip=self.d.ip, name="edge", status=Status.SUCCESS)
        self.assertEqual(selectors.device_tree(other.pk), empty)
        self.assertEqual(selectors.device_tree(self.d.pk)["device"], "edge")
        self.collect()
        BackupLog.objects.all().delete()
        BackupLog.objects.create(ip=other.ip, name="edge", status=Status.SUCCESS)
        self.assertEqual(selectors.device_tree(other.pk), empty)
        self.assertEqual(selectors.device_tree(self.d.pk)["device"], "edge")
        self.assertEqual(selectors.folder_owners([other, self.d])["edge"].pk, self.d.pk)

    def test_unnamed_device_without_files_has_no_folder(self):
        other = Device.objects.create(ip="192.0.2.8", device_type="cisco_ios")
        self.assertEqual(selectors.device_tree(other.pk), {"device": None, "years": []})

    def test_export_timeline_includes_all_changes_beyond_two_hundred(self):
        files = []
        for i in range(202):
            path = self.path.parent / f"version_{i}.txt"
            path.write_text(f"hostname edge\ninterface {i}\nend\n")
            files.append(path)
        part = change_reports._build_part(self.path.parent, files, [self.now] * len(files),
                                          range(202), [], range(202))
        rows = [row for row in part["timeline"] if not row["first"]]
        self.assertEqual(part["changes"], 201)
        self.assertEqual([r["file"] for r in rows], [f.name for f in reversed(files[1:])])

    def test_fallback_hostname_already_belongs_to_another_device(self):
        other = Device.objects.create(ip="192.0.2.8", name="edge_192_0_2_9", device_type="cisco_ios")
        third = Device.objects.create(ip="192.0.2.9", name="warehouse", device_type="cisco_ios")
        self.collect()

        def fetch(device, hostname):
            data = SimpleNamespace(hostname=hostname, text="hostname same\ninterface Ethernet0/1\nend\n")
            with patch.object(services.ssh_client, "fetch_config", return_value=data):
                return services.backup_device(device, preflight={"approved_ip": device.ip, "ping": {"up": True}})

        self.assertEqual(fetch(other, other.name)["status"], "SUCCESS")
        self.assertEqual(fetch(third, "edge")["status"], "SUCCESS")
        self.assertEqual(RecoveryPoint.objects.values("folder").distinct().count(), 3)
        self.assertEqual(fetch(third, "edge")["status"], "UNCHANGED")

    def test_shared_folder_cannot_be_bound_or_reported_as_verified(self):
        point = self.collect()
        recovery.check(point)
        other = Device.objects.create(ip="192.0.2.8", name="leaf", device_type="cisco_ios", last_run=self.now)
        with self.assertRaises(ValueError):
            recovery.bind(other, "edge", self.path, self.now)
        RecoveryPoint.objects.create(device=other, ip=other.ip, folder="edge", file=point.file,
                                     collected_at=self.now, captured_at=point.captured_at, state="verified")
        self.assertEqual(selectors.recovery_points(), {})

    def test_conflicting_owner_rejected_before_snapshot_is_published(self):
        self.collect()
        other = Device.objects.create(ip="192.0.2.8", name="leaf", device_type="cisco_ios")
        staged = SimpleNamespace(final=self.path)
        with patch.object(repositories,"publish_staged") as publish, patch.object(repositories,"discard_staged"):
            with self.assertRaises(services.SaveFailed):
                services.commit_result(other,"edge",Status.SUCCESS,"new",staged=staged)
            publish.assert_not_called()
        self.assertFalse(RecoveryPoint.objects.filter(device=other).exists())
        self.assertEqual(repositories.read_text(self.path),"hostname edge\nend\n")

    def test_missing_comparison_source_cannot_be_recorded_unchanged(self):
        self.path.unlink()
        with self.assertRaises(services.SaveFailed):
            self.collect()
        self.assertFalse(RecoveryPoint.objects.filter(device=self.d).exists())
        self.assertFalse(BackupLog.objects.filter(ip=self.d.ip).exists())

    def test_reserved_fallback_is_rechecked_before_use(self):
        self.collect()
        other = Device.objects.create(ip="192.0.2.8", name="leaf", device_type="cisco_ios")
        third = Device.objects.create(ip="192.0.2.9", name="warehouse", device_type="cisco_ios")
        reserved = services.backup_folder_name(other, "EDGE_192_0_2_9")
        self.addCleanup(services._release_claim, reserved, other.ip)
        claimed = services.backup_folder_name(third, "edge")
        self.addCleanup(services._release_claim, claimed, third.ip)
        self.assertEqual(claimed, "edge_192_0_2_9_2")

    def test_dashboard_backup_age_requires_current_device_identity(self):
        from config import container

        old = BackupLog.objects.create(ip=self.d.ip, name="prior-owner", status=Status.SUCCESS)
        BackupLog.objects.filter(pk=old.pk).update(ts=self.d.created_at-timedelta(days=1))
        age = container.monitoring().backup_age()
        self.assertEqual((age["buckets"]["day"], age["buckets"]["never"]), (0, 1))
        self.collect()
        age = container.monitoring().backup_age()
        self.assertEqual((age["buckets"]["day"], age["buckets"]["never"]), (1, 0))
        self.assertTrue(BackupLog.objects.filter(pk=old.pk).exists())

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
