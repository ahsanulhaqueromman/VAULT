"""A database that cannot be reached is logged as one short line, at most every 5 minutes; other errors unchanged."""
import logging
import unittest
from unittest import mock

from infrastructure.shared import log_filters
from infrastructure.shared.log_filters import DatabaseDownFilter


class OperationalError(Exception):
    pass


def record(msg, exc):
    try:
        try:
            raise OperationalError('connection to server at "127.0.0.1", port 5432 failed: '
                                   'fe_sendauth: no password supplied') if exc == "db" else ValueError("bug")
        except Exception as inner:
            raise RuntimeError("wrapped") from inner
    except RuntimeError:
        import sys
        return logging.LogRecord("dbms", logging.WARNING, __file__, 1, msg, None, sys.exc_info())


class DriverError(Exception):
    """Like a psycopg error: carries the server's SQLSTATE."""
    def __init__(self, msg, sqlstate):
        super().__init__(msg)
        self.sqlstate = sqlstate


def record_with_state(msg, sqlstate):
    """Django's OperationalError wrapping a driver error with this SQLSTATE."""
    import sys
    try:
        try:
            raise DriverError("server error", sqlstate)
        except DriverError as inner:
            raise OperationalError("server error") from inner
    except OperationalError:
        return logging.LogRecord("dbms", logging.ERROR, __file__, 1, msg, None, sys.exc_info())


class DatabaseDownFilterTests(unittest.TestCase):
    def test_connection_failure_is_one_line_with_a_hint(self):
        rec = record("Could not check per-device login limits", "db")
        self.assertTrue(DatabaseDownFilter().filter(rec))
        self.assertIsNone(rec.exc_info)
        text = rec.getMessage()
        self.assertIn("no password supplied", text)
        self.assertIn("RADIUS_DB_PASSWORD", text)

    def test_repeats_are_left_out_for_five_minutes_then_counted(self):
        f, clock = DatabaseDownFilter(), [1000.0]
        with mock.patch.object(log_filters.time, "monotonic", lambda: clock[0]):
            self.assertTrue(f.filter(record("limits", "db")))
            self.assertFalse(f.filter(record("limits", "db")))
            self.assertFalse(f.filter(record("limits", "db")))
            self.assertTrue(f.filter(record("other message", "db")))      # a different warning is not hidden
            clock[0] += 301
            rec = record("limits", "db")
            self.assertTrue(f.filter(rec))
            self.assertIn("left out 2 times", rec.getMessage())

    def test_database_up_but_query_failed_keeps_its_traceback(self):
        """Query timeout, deadlock, lock wait: also OperationalError, but the database answered."""
        for state in ("57014", "40P01", "55P03"):
            with self.subTest(sqlstate=state):
                rec = record_with_state("Report query failed", state)
                self.assertTrue(DatabaseDownFilter().filter(rec))
                self.assertIsNotNone(rec.exc_info)
                self.assertEqual(rec.getMessage(), "Report query failed")

    def test_server_side_connection_failures_are_one_line(self):
        for state in ("08006", "28P01", "3D000", "57P03", "53300"):
            with self.subTest(sqlstate=state):
                rec = record_with_state("limits", state)
                self.assertTrue(DatabaseDownFilter().filter(rec))
                self.assertIsNone(rec.exc_info)

    def test_other_errors_keep_their_traceback(self):
        rec = record("Database error", "bug")
        self.assertTrue(DatabaseDownFilter().filter(rec))
        self.assertIsNotNone(rec.exc_info)
        self.assertEqual(rec.getMessage(), "Database error")


if __name__ == "__main__":
    unittest.main()
