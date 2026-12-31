"""Nonblocking shared search admission and a total SQL execution budget."""

from contextlib import contextmanager
from math import ceil
from time import monotonic

from django.conf import settings
from django.db import DatabaseError

from domain.shared.errors import TooManyAttempts, Unavailable

# One-argument advisory locks use a disjoint key space from two-argument
# per-user locks. These namespaces do not overlap the fleet-worker locks.
GLOBAL_SLOT_BASE = 0x5641554C495000
USER_SLOT_BASE = 0x56414950


def _claim_slot(cursor, owner_id=None):
    if owner_id is not None:
        for slot in range(settings.IP_SEARCH_PER_USER):
            cursor.execute(
                "SELECT pg_try_advisory_xact_lock(%s, hashint8(%s::bigint))",
                [USER_SLOT_BASE + slot, owner_id],
            )
            if cursor.fetchone()[0]:
                break
        else:
            raise TooManyAttempts("You already have IP searches running. Retry in a moment.")
    for slot in range(settings.IP_SEARCH_CONCURRENT):
        cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [GLOBAL_SLOT_BASE + slot])
        if cursor.fetchone()[0]:
            return
    raise TooManyAttempts("IP Search is busy. Retry in a moment.")


def _timeout():
    return Unavailable("IP Search exceeded its time budget. Narrow the IP or subnet and retry.")


class _Deadline:
    def __init__(self, deadline, statement_cap):
        self.deadline = deadline
        self.statement_cap = statement_cap

    def __call__(self, execute, sql, params, many, context):
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise _timeout()
        # statement_timeout is per SQL statement. Tightening it before each
        # statement enforces one wall-clock budget across count/page hydration
        # and avoids overriding any stricter administrator-defined timeout.
        timeout_ms = ceil(remaining * 1000)
        if self.statement_cap > 0:
            timeout_ms = min(self.statement_cap, timeout_ms)
        execute("SELECT set_config('statement_timeout', %s, true)", [str(timeout_ms)], False, context)
        return execute(sql, params, many, context)


@contextmanager
def search_budget(connection, *, owner_id=None, suggest=False, standalone=True):
    """Run inside search's transaction. Locks release on commit/rollback, never on a timer."""
    with connection.cursor() as cursor:
        _claim_slot(cursor, owner_id)
        cursor.execute("SELECT current_setting('statement_timeout'), setting::int "
                       "FROM pg_settings WHERE name='statement_timeout'")
        previous, statement_cap = cursor.fetchone()
    budget = settings.IP_SUGGEST_TIMEOUT_SECONDS if suggest else settings.IP_SEARCH_TIMEOUT_SECONDS
    deadline = _Deadline(monotonic() + budget, statement_cap)
    with connection.execute_wrapper(deadline):
        yield
    # When nested in a caller-owned transaction, its savepoint may commit and
    # leave SET LOCAL in effect. Restore on success; on failure the enclosing
    # savepoint rolls back these settings automatically.
    if not standalone:
        with connection.cursor() as cursor:
            cursor.execute("SELECT set_config('statement_timeout', %s, true)", [previous])


def translate_search_timeout(exc):
    """Expose query cancellation without leaking SQL or returning partial results."""
    if isinstance(exc, DatabaseError) and getattr(exc.__cause__, "sqlstate", None) == "57014":
        raise _timeout() from exc
    raise exc
