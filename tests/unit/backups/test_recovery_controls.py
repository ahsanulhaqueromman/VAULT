"""Run the real backup request, job dispatch and collection code with offline ports."""
import json
import sys
import unittest
from contextlib import ExitStack, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as Row
from unittest import mock

import infrastructure.backups as backups
from domain.backups.config_guard import ReductionApproval
from tests.unit.backups.test_backup_use_cases import make
from tests.unit.shared.test_offline_guards import isolated


class ManualBackupTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        deps = {name: mock.MagicMock() for name in (
            "django.conf", "django.core.cache", "django.utils", "django.db", "django.db.models",
            "django.http", "infrastructure.backups.models", "infrastructure.backups.selectors",
            "infrastructure.devices.models", "infrastructure.devices.queries", "infrastructure.audit.models",
            "infrastructure.scheduling.services", "infrastructure.scheduling.selectors",
            "infrastructure.shared.db_locks", "core.netguard", "presentation.shared.audit",
            "presentation.shared.notifications", "config",
        )}
        stack.enter_context(mock.patch.dict(sys.modules, deps))
        for key in ("core.api", "core.utils"):
            sys.modules.pop(key, None)
        for key in ("recovery", "ssh_client", "repositories"):
            stack.enter_context(mock.patch.object(backups, key, mock.MagicMock(), create=True))
        deps["django.http"].JsonResponse = lambda data, status=200: (status, data)
        deps["django.http"].Http404 = LookupError
        deps["django.conf"].settings.SHRINK_GUARD_PERCENT = 50
        deps["django.utils"].timezone.localtime.return_value = datetime(2026, 1, 1, tzinfo=timezone.utc)
        deps["core.netguard"].inventory_mode.return_value = True
        deps["infrastructure.backups.models"].Status = Row(SUCCESS="SUCCESS", UNCHANGED="UNCHANGED", FAILED="FAILED")
        self.device = Row(id=7, name="edge", ip="192.0.2.7")
        deps["infrastructure.devices.queries"].devices_with_ids.return_value = [self.device]
        self.audit = deps["infrastructure.audit.models"].AuditEvent.objects.create
        self.service = isolated("infrastructure.backups.services")
        sys.modules["infrastructure.backups.services"] = self.service
        self.jobs = isolated("infrastructure.backups.backup_jobs")
        sys.modules["infrastructure.backups.backup_jobs"] = self.jobs
        self.jobs._start_guard = nullcontext
        self.jobs.job_running = lambda: False
        self.jobs.BackupJob.objects.create.return_value = Row(pk="testjob")
        self.jobs.threading = mock.MagicMock()
        self.jobs.uuid = mock.MagicMock()
        self.jobs._beat = mock.Mock()
        self.service._devices = mock.MagicMock()
        self.service.backup_folder_name = lambda *_: "edge"
        self.service.finalize_failure = mock.Mock()
        self.storage = self.service.storage
        self.storage.latest_file.return_value = Path("edge/previous.txt")
        # This offline unit fixture stands in for an existing comparison file and
        # an unclaimed folder. Actual disappearance/conflict are PostgreSQL regressions.
        original_is_file = Path.is_file
        stack.enter_context(mock.patch.object(Path, "is_file", autospec=True,
            side_effect=lambda path: path == Path("edge/previous.txt") or original_is_file(path)))
        self.service.recovery.folder_lock.side_effect = lambda *_: nullcontext()
        self.service.recovery.other_owner.return_value = ""
        self.storage.read_text.return_value = "hostname edge\n" + "interface Gi1\n" * 250
        self.storage.stage_backup.return_value = Row(name="edge", rel="new.txt", final=Path("edge/new.txt"))
        self.service.recovery.check.return_value = "verified"
        self.storage.prune_versions.return_value = False
        self.service.record_change = mock.Mock()
        self.uc = make()
        self.uc.actions = self.service
        deps["config"].container.backups.return_value = self.uc
        self.view = isolated("presentation.backups.views")

    def request(self, payload, role="admin"):
        user = Row(username="reviewer", pk=4, is_authenticated=True, is_active=True, is_superuser=False,
                   has_role=lambda minimum: minimum == "operator" or role == "admin")
        return self.view.start_backup(Row(user=user, method="POST", path="/api/backup",
                                          body=json.dumps(payload).encode()))

    def collect(self, reason, approval=None, text="hostname edge\nend\n"):
        self.service.ssh_client.fetch_config.return_value = Row(hostname="edge", text=text)
        control = Row(is_set=lambda: False, shrink_approval=approval)
        return self.service.backup_device(self.device, reason, abort=control,
                                          preflight={"approved_ip": self.device.ip, "ping": {"up": True}})

    def test_normal_manual_single_inventory_and_retry_keep_guard(self):
        for ids in ([7], []):
            self.assertEqual(self.request({"ids": ids}, "operator")[0], 200)
            self.assertIsNone(self.jobs.threading.Thread.call_args.kwargs["kwargs"]["approval"])
        for reason in ("manual", "manual-force", "manual-reduced", "retry-after-reconnect", "scheduled"):
            result = self.collect(reason)
            self.assertEqual((result["status"], result["failure"]), ("FAILED", "permanent"))
        self.storage.stage_backup.assert_not_called()
        self.audit.assert_not_called()

    def test_approval_requires_admin_one_id_and_current_address(self):
        data = {"ids": [7], "confirm_smaller_for": self.device.ip}
        self.assertEqual(self.request(data, "operator")[0], 403)
        for change in ({"ids": []}, {"ids": [7, 8]}, {"ids": [True]}, {"confirm_smaller_for": True},
                       {"confirm_smaller_for": "192.0.2.8"}, {"force_ssh": True}):
            self.assertEqual(self.request({**data, **change})[0], 400)
        self.jobs.threading.Thread.assert_not_called()
        self.audit.assert_not_called()

    def test_explicit_reduction_protects_previous_and_records_both_events(self):
        status, body = self.request({"ids": [7], "confirm_smaller_for": self.device.ip})
        self.assertEqual((status, body), (200, {"job": "testjob"}))
        approval = self.jobs.threading.Thread.call_args.kwargs["kwargs"]["approval"]
        self.assertEqual(approval, ReductionApproval("testjob", "reviewer", 7, self.device.ip))
        calls = mock.Mock()
        calls.attach_mock(self.service.record_change, "change")
        calls.attach_mock(self.storage.prune_versions, "prune")
        result = self.collect("manual-reduced", approval)
        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual([c.kwargs["action"] for c in self.audit.call_args_list],
                         ["backup.shrink_approved", "backup.shrink_applied"])
        self.storage.protect_previous.assert_called_once_with(Path("edge/previous.txt"))
        self.assertEqual([c[0] for c in calls.mock_calls], ["change", "prune"])

    def test_approval_cannot_waive_completeness_or_move_to_another_device(self):
        approval = ReductionApproval("testjob", "reviewer", 7, self.device.ip)
        for text in ("", "hostname edge\n--More--", "config\x00data"):
            self.assertEqual(self.collect("manual-reduced", approval, text)["status"], "FAILED")
        self.device.id = 8
        self.assertEqual(self.collect("manual-reduced", approval)["status"], "FAILED")
        self.storage.stage_backup.assert_not_called()

    def test_audit_failure_prevents_dispatch_and_publication(self):
        self.audit.side_effect = RuntimeError("audit offline")
        with self.assertLogs("dbms", level="ERROR"):
            self.assertEqual(self.request({"ids": [7], "confirm_smaller_for": self.device.ip})[0], 500)
            approval = ReductionApproval("testjob", "reviewer", 7, self.device.ip)
            self.assertEqual(self.collect("manual-reduced", approval)["status"], "FAILED")
        self.jobs.threading.Thread.assert_not_called()
        self.storage.publish_staged.assert_not_called()
        self.storage.discard_staged.assert_called_once()
        self.storage.protect_previous.assert_not_called()

    def test_incomplete_or_oversized_read_preserves_last_good_snapshot(self):
        ssh = self.service.ssh_client
        ssh.failure_kind.return_value = "permanent"
        ssh.explain_failure.side_effect = lambda error, device: str(error)
        for message in ("Incomplete SSH response", "SSH command output limit exceeded"):
            ssh.fetch_config.side_effect = ValueError(message)
            result = self.collect("scheduled")
            self.assertEqual(result["status"], "FAILED")
            self.assertIn(message, result["message"])
        self.storage.stage_backup.assert_not_called()
        self.service.recovery.bind.assert_not_called()
        self.storage.prune_versions.assert_not_called()

    def test_unverified_new_snapshot_cannot_trigger_pruning(self):
        self.service.recovery.check.return_value = "mismatch"
        self.collect("manual", text="interface Ethernet1\n" * 250)
        self.service.recovery.check.assert_called_once()
        self.storage.prune_versions.assert_not_called()

    def test_unchanged_collection_binds_existing_file_and_rechecks(self):
        self.collect("manual", text=self.storage.read_text.return_value)
        self.assertEqual(self.service.recovery.bind.call_args.args[2], Path("edge/previous.txt"))
        self.service.recovery.check.assert_called_once()
        self.storage.stage_backup.assert_not_called()

    def test_scheduler_never_trims_recent_logs_by_volume(self):
        jobs = mock.MagicMock()
        jobs.job_running.return_value = True
        with mock.patch.dict(sys.modules, {"infrastructure.backups.backup_jobs": jobs}):
            sys.modules.pop("infrastructure.scheduling.services", None)
            scheduler = isolated("infrastructure.scheduling.services", "infrastructure.scheduling.models")
            scheduler.all_settings.return_value = {"log_retention_months": "12"}
            scheduler.scheduler_tick()
        jobs.close_stale_jobs.assert_called_once()
        self.service.BackupLog.objects.filter.assert_not_called()

    def test_check_is_bound_to_exact_file_and_cannot_overwrite_newer_record(self):
        recovery = isolated("infrastructure.backups.recovery")
        point = Row(device_id=7, collected_at=datetime.now(timezone.utc),
                    folder="edge", file="day/edge.txt", checked_at=None)
        repo = recovery.RecoveryPoint.objects
        repo.filter.return_value.update.return_value = 1
        self.storage.verify_snapshot.return_value = ("verified", "")
        self.assertEqual(recovery.check(point), "verified")
        self.storage.verify_snapshot.assert_called_once_with("edge", "day/edge.txt")
        repo.filter.assert_called_once_with(device_id=7, collected_at=point.collected_at,
                                            folder="edge", file="day/edge.txt", checked_at=None)
        repo.filter.return_value.update.return_value = 0
        self.assertEqual(recovery.check(point), "unknown")
        repo.filter.return_value.update.return_value = 1
        self.storage.verify_snapshot.side_effect = recovery.ApiError(404, "Not found")
        self.assertEqual(recovery.check(point), "missing")

    def test_expired_diff_retains_change_metadata(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "new.txt").write_text("hostname demo")
            rows = self.service.ConfigChange.objects.filter.return_value
            rows.values_list.return_value = [(11, "new.txt", "old.txt")]
            self.assertEqual(self.service.drop_changes_without_files([path]), 0)
            rows.update.assert_called_once_with(previous="")
            rows.delete.assert_not_called()

    def test_retention_uses_only_selected_time_cutoff_or_forever(self):
        from domain.scheduling.rules import retention_cutoff
        settings = sys.modules["infrastructure.scheduling.selectors"]
        logs = self.service.BackupLog.objects
        settings.retention_cutoff.return_value = None
        self.assertEqual(self.service.prune_old_logs(), 0)
        logs.filter.assert_not_called()
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        for months in (12, 24, 48):
            cutoff = retention_cutoff(months, now)
            settings.retention_cutoff.return_value = cutoff
            logs.filter.return_value.exclude.return_value.delete.return_value = (1, {})
            self.service.ConfigChange.objects.filter.return_value.delete.return_value = (0, {})
            self.assertEqual(self.service.prune_old_logs(now), 1)
            logs.filter.assert_called_with(ts__lt=cutoff)
            self.assertFalse(logs.order_by.called)
