"""Retention: old configuration files go, the newest of each device stays, and the "changes to review" whose
Diff needs a deleted file can be found."""
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from infrastructure.backups import repositories as storage


def _snapshot(folder, stamp):
    when = datetime.strptime(stamp, "%Y%m%d_%H%M%S")
    day = folder / f"{when:%Y}" / f"{when:%b}" / f"{when:%d}"
    day.mkdir(parents=True, exist_ok=True)
    path = day / f"{folder.name}_{stamp}.txt"
    path.write_text(f"hostname {folder.name}\n")
    return path


class PruneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        patcher = mock.patch.object(storage, "root", return_value=self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        changed = mock.patch.object(storage, "_changed")      # the version index lives in Django's cache
        changed.start()
        self.addCleanup(changed.stop)
        self.addCleanup(self.tmp.cleanup)
        storage._INDEX.clear()

    def test_prune_reports_the_folders_that_lost_a_file_and_keeps_the_newest(self):
        sw1, sw2 = self.root / "sw1", self.root / "sw2"
        old = _snapshot(sw1, "20240101_020000")
        newest = _snapshot(sw1, "20260101_020000")
        only = _snapshot(sw2, "20240101_020000")          # old, but the only one: kept
        folders = []
        count, _ = storage.prune_older_than(datetime(2025, 1, 1).timestamp(), removed_from=folders)
        self.assertEqual(count, 1)
        self.assertEqual([f.name for f in folders], ["sw1"])
        self.assertFalse(old.exists())
        self.assertTrue(newest.exists() and only.exists())

    def test_changes_to_review_whose_file_is_gone_are_found(self):
        sw1 = self.root / "sw1"
        old = _snapshot(sw1, "20240101_020000")
        new = _snapshot(sw1, "20260101_020000")
        rel = lambda p: p.relative_to(sw1).as_posix()
        rows = [(1, rel(new), rel(old)), (2, rel(new), "2023/Jan/01/sw1_20230101_020000.txt")]
        self.assertEqual(storage.missing_files(sw1, rows), [2])     # its previous version was pruned
        storage.prune_older_than(datetime(2025, 1, 1).timestamp())
        self.assertEqual(storage.missing_files(sw1, rows), [1, 2])  # now the first one's too

    def test_keep_versions_prune_removes_emptied_date_folders_with_run_json(self):
        sw1 = self.root / "sw1"
        old = _snapshot(sw1, "20240101_020000")
        (old.parent / "run.json").write_text('{"status": "SUCCESS"}')
        newest = _snapshot(sw1, "20260101_020000")
        with mock.patch.object(storage, "settings", SimpleNamespace(KEEP_VERSIONS=1, configured=False)):
            self.assertTrue(storage._prune("sw1"))
        self.assertFalse(old.exists())
        self.assertFalse((self.root / "sw1" / "2024").exists())
        self.assertTrue(newest.exists())


if __name__ == "__main__":
    unittest.main()
