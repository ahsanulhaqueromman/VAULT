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

    def test_small_archive_in_memory(self):
        count, files = self._zip(32 * 1024 * 1024)
        self.assertEqual(count, 2)
        self.assertEqual(files["sw1_20261201.txt"], "hostname sw1\npassword 7 secret\n")

    def test_large_archive_spills_to_disk_with_the_same_content(self):
        count, files = self._zip(1, transform=lambda text: text.replace("secret", "<removed>"))
        self.assertEqual(count, 2)
        self.assertEqual(files["sw2_20261201.txt"], "hostname sw2\npassword 7 <removed>\n")


if __name__ == "__main__":
    unittest.main()
