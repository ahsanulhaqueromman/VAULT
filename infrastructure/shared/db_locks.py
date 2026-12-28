"""Cross-process locks on the shared PostgreSQL database."""
from contextlib import contextmanager

from django.db import connection, connections, transaction


@contextmanager
def advisory_xact_lock(key, using="default"):
    """Open a transaction and hold PostgreSQL's transaction-level advisory lock `key` until it commits or rolls
    back. Every process that asks for the same key waits for it, so "check, then create" inside the block cannot
    run twice at once in different processes. Other database engines get only the transaction."""
    conn = connection if using == "default" else connections[using]
    ctx = transaction.atomic() if using == "default" else transaction.atomic(using=using)
    with ctx:
        if conn.vendor == "postgresql":
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", [int(key)])
        yield
