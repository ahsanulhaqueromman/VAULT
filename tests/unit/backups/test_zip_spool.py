"""zip_of: download archives are spooled (memory, then a temporary file) instead of growing in RAM without limit."""
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from infrastructure.backups import repositories as storage


class ZipSpoolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for name in ("sw1", "sw2"):
            day = self.root / name / "2026" / "Dec" / "01"
            day.mkdir(parents=True)
            (day / f"{name}_20261201_020000.txt").write_bytes(f"hostname {name}\npassword 7 secret\n".encode())
        patcher = mock.patch.object(storage, "root", return_value=self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        storage._INDEX.clear()

    def _zip(self, spool_bytes, transform=None):
        with mock.patch.object(storage, "ZIP_SPOOL_BYTES", spool_bytes):
            buf, count = storage.zip_of(sorted(p for p in self.root.iterdir()), transform=transform)
        self.addCleanup(buf.close)
        self.assertEqual(buf.tell(), 0)            # ready for the download response
        with zipfile.ZipFile(buf) as z:
            return count, {n: z.read(n).decode() for n in z.namelist()}

    def test_unreadable_snapshot_aborts_instead_of_returning_a_partial_zip(self):
        with mock.patch.object(storage, "read_text", side_effect=["ok", OSError("gone")]):
            with self.assertRaises(storage.ApiError):
                storage.zip_of([self.root / "sw1", self.root / "sw2"], transform=str)

    def test_small_archive_in_memory(self):
        count, files = self._zip(32 * 1024 * 1024)
        self.assertEqual(count, 2)
        self.assertEqual(files["sw1_20261201.txt"], "hostname sw1\npassword 7 secret\n")

    def test_large_archive_spills_to_disk_with_the_same_content(self):
        count, files = self._zip(1, transform=lambda text: text.replace("secret", "<removed>"))
        self.assertEqual(count, 2)
        self.assertEqual(files["sw2_20261201.txt"], "hostname sw2\npassword 7 <removed>\n")

    def test_folders_of_deduplicates_and_skips_invalid_names(self):
        folders = storage.folders_of(["sw1", "sw1", "sw2", "bad\x00name"])
        self.assertEqual([f.name for f in folders], ["sw1", "sw2"])

    def test_zip_every_version_tolerates_unresolved_root_and_resolved_folder(self):
        resolved = self.root.resolve()
        buf, count = storage.zip_of([resolved / "sw1"], every_version=True)
        self.addCleanup(buf.close)
        self.assertEqual(count, 1)
        with zipfile.ZipFile(buf) as z:
            self.assertEqual(z.namelist(), ["sw1/2026/Dec/01/sw1_20261201_020000.txt"])


if __name__ == "__main__":
    unittest.main()
