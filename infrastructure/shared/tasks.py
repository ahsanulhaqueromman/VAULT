"""TaskRunner adapter: one daemon thread per named task, never two of the same name at once."""
import logging
import threading

from django.db import connections

logger = logging.getLogger("dbms")


class ThreadTaskRunner:
    _lock = threading.Lock()
    _running = set()

    def start(self, name, work):
        with self._lock:
            if name in self._running:
                return False
            self._running.add(name)

        def run():
            try:
                work()
            except Exception:
                logger.exception("Background task %s failed", name)
            finally:
                connections.close_all()
                with self._lock:
                    self._running.discard(name)

        threading.Thread(target=run, name=f"task-{name}", daemon=True).start()
        return True

    def running(self, name):
        with self._lock:
            return name in self._running
