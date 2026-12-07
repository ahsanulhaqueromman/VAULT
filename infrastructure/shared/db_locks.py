"""Cross-process locks on the shared PostgreSQL database."""
from contextlib import contextmanager

from django.db import connection, transaction


@contextmanager
def advisory_xact_lock(key):
    """Open a transaction and hold PostgreSQL's transaction-level advisory lock `key` until it commits or rolls
    back. Every process that asks for the same key waits for it, so "check, then create" inside the block cannot
    run twice at once in different processes. Other database engines get only the transaction."""
    with transaction.atomic():
        if connection.vendor == "postgresql":
            with connection.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", [int(key)])
        yield
