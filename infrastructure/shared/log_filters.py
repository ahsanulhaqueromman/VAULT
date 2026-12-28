"""Logging filter: a database that cannot be reached is one short line, not a traceback on every request.

Without it, a missing RADIUS database (no password in .env, PostgreSQL stopped) printed a 60-line traceback for
every page and every notification poll, and the real problems in the log were lost among them. A connection
failure needs no traceback: the reason is in the error message. The same warning is repeated at most once every
REPEAT_SECONDS, with the number of times it was left out. Every other exception is logged unchanged.
"""
import logging
import threading
import time

REPEAT_SECONDS = 300
MAX_KEYS = 500               # different warnings remembered for REPEAT_SECONDS
_HINTS = {
    "no password supplied": "set the database password in .env (DBMS_DB_PASSWORD / RADIUS_DB_PASSWORD)",
    "password authentication failed": "the database password in .env is wrong",
    "does not exist": "create the database or user, or fix the name in .env",
    "Connection refused": "PostgreSQL is not running or listens on another host/port",
    "timeout expired": "PostgreSQL is not running or not reachable at that host/port",
}


# SQLSTATEs that mean "could not connect / connection lost": connection exception (08), login rejected (28),
# no such database (3D), server shutting down or starting (57P01-57P03), too many connections (53300).
# A query timeout, deadlock or lock wait is also an OperationalError, but the database is up: those keep their
# traceback. A failure before the server answered (refused, no password) has no SQLSTATE.
_CONNECTION_STATES = ("08", "28", "3D", "57P01", "57P02", "57P03", "53300")


def _connection_error(exc):
    """The first OperationalError in the exception chain when it is a connection failure, or None."""
    chain, seen = [], set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        chain.append(exc)
        exc = exc.__cause__ or exc.__context__
    found = next((e for e in chain if type(e).__name__ == "OperationalError"), None)
    if found is None:
        return None
    for e in chain:
        state = getattr(e, "sqlstate", None) or getattr(e, "pgcode", None)
        if isinstance(state, str) and state and not state.startswith(_CONNECTION_STATES):
            return None                    # the server answered with another error: not "not reachable"
    return found


class DatabaseDownFilter(logging.Filter):
    def __init__(self, name=""):
        super().__init__(name)
        self._lock = threading.Lock()
        self._last = {}            # (logger, message) -> (time logged, times left out since)

    def filter(self, record):
        exc = _connection_error(record.exc_info[1]) if record.exc_info else None
        if exc is None:
            return True
        reason = " ".join(str(exc).split())[:300] or type(exc).__name__      # whole message, on one line
        hint = next((h for k, h in _HINTS.items() if k in reason), "")
        key = (record.name, record.getMessage())
        now = time.monotonic()
        with self._lock:
            last, skipped = self._last.get(key, (None, 0))
            if last is not None and now - last < REPEAT_SECONDS:
                self._last[key] = (last, skipped + 1)
                return False
            if len(self._last) >= MAX_KEYS:            # messages that differ every time: do not grow forever
                self._last.clear()
            self._last[key] = (now, 0)
        record.msg = "%s (database not reachable: %s%s)%s" % (
            record.getMessage(), reason, f"; {hint}" if hint else "",
            f" [left out {skipped} times in the last {REPEAT_SECONDS // 60} min]" if skipped else "")
        record.args, record.exc_info, record.exc_text = None, None, None
        return True
