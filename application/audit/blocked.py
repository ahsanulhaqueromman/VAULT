"""Bound repeated blocked-login audit writes without altering authentication.

The deployed Waitress web server uses one process and multiple threads. Keep
the first detailed event per address per window, capped globally, and aggregate
more requests in bounded memory. Persist summaries in one batch. Unflushed
counts may be lost on a hard crash (not used to decide whether login is allowed).
"""
import logging
import threading
import time
from dataclasses import replace

from domain.audit import rules

logger = logging.getLogger(__name__)


class BlockedAudit:
    def __init__(self, store, clock=time.monotonic, limit=20, seconds=60):
        self.store = store
        self.clock = clock
        self.limit = limit
        self.seconds = seconds
        self.lock = threading.Lock()
        self.deadline = clock() + seconds
        self.retry_at = None
        self.samples = {}
        self.overflow = 0

    def _summary(self, address, count):
        detail = ("Repeated blocked attempts from this address; account/browser details grouped"
                  if address else "Additional blocked attempts beyond the detail limit; sources grouped")
        return replace(rules.entry("", "login.blocked", "", detail, address), occurrences=count)

    def _flush_locked(self, now, force=False):
        if not force and (now < self.deadline or (self.retry_at is not None and now < self.retry_at)):
            return
        rows = [self._summary(address, count) for address, count in self.samples.items() if count]
        if self.overflow:
            rows.append(self._summary(None, self.overflow))
        if rows:
            try:
                self.store.add_many(rows)
            except Exception:
                self.retry_at = now + self.seconds
                logger.warning("Blocked-login audit summary write failed; retrying later", exc_info=True)
                return
        self.samples.clear()
        self.overflow = 0
        self.retry_at = None
        self.deadline = now + self.seconds

    def flush(self, force=False):
        with self.lock:
            self._flush_locked(self.clock(), force)

    def record(self, entry):
        with self.lock:
            now = self.clock()
            self._flush_locked(now)
            address = entry.remote_addr
            if address in self.samples:
                self.samples[address] += 1
                return
            if not address or self.retry_at is not None or len(self.samples) >= self.limit:
                self.overflow += 1
                return
            self.samples[address] = 0
            try:
                self.store.add(entry)
            except Exception:
                # Never turn a rejected login into a 500 or hammer a failed DB.
                # Keep the count in the bounded buffer and retry on the next interval.
                self.samples[address] = 1
                self.retry_at = now + self.seconds
                logger.warning("Blocked-login audit detail write failed; retaining count", exc_info=True)
