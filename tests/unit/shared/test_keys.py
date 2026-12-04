"""core.keys.load_or_create_key: a key once written is never replaced, also when two processes start together."""
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from core import keys


class KeyFileTests(unittest.TestCase):
    def test_existing_key_is_kept(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "secret.key"
            first = keys.load_or_create_key(path, lambda: b"first")
            self.assertEqual(keys.load_or_create_key(path, lambda: b"second"), first)
            if os.name != "nt":                       # Windows has no Unix file modes (chmod sets read-only only)
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()), ["secret.key"])     # no temp file left

    def test_racing_creators_all_read_the_same_key(self):
        """Both processes see "no key yet", both generate one: the second must not overwrite the first."""
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "secret.key"
            real_exists, gate = Path.exists, threading.Barrier(2)

            def exists(self):
                answer = real_exists(self)
                if self == path and not answer:
                    gate.wait(timeout=5)              # both threads pass the check before either writes
                return answer

            results, counter, lock = [], iter(range(100)), threading.Lock()

            def make():
                with lock:
                    return f"key-{next(counter)}".encode()

            def worker():
                results.append(keys.load_or_create_key(path, make))
            with mock.patch.object(Path, "exists", exists):
                threads = [threading.Thread(target=worker) for _ in range(2)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
            self.assertEqual(len(results), 2)
            self.assertEqual(results[0], results[1])
            self.assertEqual(path.read_bytes(), results[0])


if __name__ == "__main__":
    unittest.main()
