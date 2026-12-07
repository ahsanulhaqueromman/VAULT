"""advisory_xact_lock: one PostgreSQL advisory lock per transaction, so two processes cannot both start a job."""
import unittest
from contextlib import contextmanager
from unittest import mock

from infrastructure.shared import db_locks


class FakeCursor:
    def __init__(self, log):
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params):
        self.log.append(("sql", sql, params))


class FakeConnection:
    def __init__(self, vendor, log):
        self.vendor, self.log = vendor, log

    def cursor(self):
        return FakeCursor(self.log)


def fake_transaction(log):
    @contextmanager
    def atomic():
        log.append("begin")
        yield
        log.append("commit")
    return mock.Mock(atomic=atomic)


class AdvisoryLockTests(unittest.TestCase):
    def run_block(self, vendor):
        log = []
        with mock.patch.object(db_locks, "connection", FakeConnection(vendor, log)), \
                mock.patch.object(db_locks, "transaction", fake_transaction(log)):
            with db_locks.advisory_xact_lock(42):
                log.append("work")
        return log

    def test_postgresql_takes_the_lock_inside_the_transaction(self):
        self.assertEqual(self.run_block("postgresql"),
                         ["begin", ("sql", "SELECT pg_advisory_xact_lock(%s)", [42]), "work", "commit"])

    def test_other_engines_get_only_the_transaction(self):
        self.assertEqual(self.run_block("sqlite"), ["begin", "work", "commit"])


if __name__ == "__main__":
    unittest.main()
