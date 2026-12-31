"""No database or network needed to verify the durable local queue."""
import os
import stat
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from infrastructure.commandlog.syslog_spool import DurableSpool, SpoolError, SpoolFull


def batch(message="username lab secret 5 sensitive", count=1, **changes):
    at = datetime(2026, 12, 31, 20, 1, tzinfo=timezone.utc)
    return dict(captured_at=at,
                events=[dict(at=at, device_ip="192.0.2.1", username="lab", source_ip="",
                             kind="command", command=message, result="", vendor="cisco", raw="sensitive")] * count,
                alarms=[], stats={"192.0.2.1": {"received": count, "recognized": count,
                                                "sample": "unparsed token=sensitive"}},
                rejected=0, rejected_ip="", dropped=0, **changes)


class SpoolTests(unittest.TestCase):
    def test_fifo_restart_redaction_and_monotonic_identity(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "syslog-spool"
            with DurableSpool(path, 1024 * 1024) as spool:
                stream = spool.stream
                first = spool.append(batch())
                second = spool.append(batch("show interfaces"))
                self.assertLess(first, second)
                self.assertNotIn("sensitive", str(spool.peek()))
                self.assertEqual(spool.peek()[0], first)
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE((path / "pending.sqlite3").stat().st_mode), 0o600)
                    with self.assertRaises(SpoolError):
                        with DurableSpool(path, 1024 * 1024):
                            pass
            with DurableSpool(path, 1024 * 1024) as restarted:
                self.assertEqual(restarted.stream, stream)
                self.assertEqual(restarted.peek()[0], first)
                restarted.acknowledge(second)  # cannot skip the oldest row
                self.assertEqual(restarted.peek()[0], first)
                restarted.acknowledge(first)
                self.assertEqual(restarted.peek()[0], second)
                restarted.acknowledge(second)
                self.assertFalse(restarted.has_pending())
                self.assertGreater(restarted.append(batch()), second)

    def test_caps_disk_and_persists_overflow_counters(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "spool"
            capacity = 128 * 1024
            count = 0
            with DurableSpool(path, capacity) as spool:
                for _ in range(100):
                    try:
                        spool.append(batch("show " + "x" * 900, count=12))
                    except SpoolFull:
                        break
                    count += 1
                self.assertGreater(count, 0)
                self.assertLess(count, 100)
                spool.note_loss(rejected=2, rejected_ip="192.0.2.7", dropped=11)
                self.assertTrue(spool.has_losses())
                self.assertLessEqual((path / "pending.sqlite3").stat().st_size, capacity)
            with DurableSpool(path, capacity) as restarted:
                self.assertTrue(restarted.has_losses())
                while row := restarted.peek():
                    restarted.acknowledge(row[0])
                self.assertIsNotNone(restarted.append(batch(count=0)))
                _, pending = restarted.peek()
                self.assertEqual((pending["rejected"], pending["rejected_ip"], pending["dropped"]),
                                 (2, "192.0.2.7", 11))
                self.assertFalse(restarted.has_losses())
                self.assertLessEqual((path / "pending.sqlite3").stat().st_size, capacity)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_nonprivate_or_symbolic_directory_refused(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "real"
            path.mkdir(mode=0o755)
            path.chmod(0o755)
            with self.assertRaises(SpoolError):
                DurableSpool(path, 1024 * 1024)
            path.chmod(0o700)
            link = Path(temp) / "linked"
            link.symlink_to(path, target_is_directory=True)
            with self.assertRaises(SpoolError):
                DurableSpool(link, 1024 * 1024)
