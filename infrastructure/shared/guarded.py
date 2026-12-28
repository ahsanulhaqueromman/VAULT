"""Keep database errors and lazy queries inside infrastructure.

guarded(module, message) wraps a module of reads or services for the composition root (config/container.py):
every function called through it

  - raises domain.shared.errors.Unavailable(message) when the database fails, so presentation answers with
    HTTP 503 and a clear sentence without importing django.db;
  - returns a list instead of a Django QuerySet, so the query runs here and never later in a view.

Everything else (constants, classes) passes through unchanged.
"""
import functools
import logging

from django.db import InterfaceError, OperationalError
from django.db.models.query import QuerySet

from domain.shared.errors import Unavailable

logger = logging.getLogger("dbms")


class _Guarded:
    def __init__(self, module, message):
        self._module, self._message = module, message

    def __getattr__(self, name):
        value = getattr(self._module, name)
        if not callable(value) or isinstance(value, type):
            return value
        message, where = self._message, f"{self._module.__name__}.{name}"

        @functools.wraps(value)
        def call(*args, **kwargs):
            try:
                result = value(*args, **kwargs)
                return list(result) if isinstance(result, QuerySet) else result
            except (OperationalError, InterfaceError) as exc:
                logger.exception("Database error in %s", where)
                raise Unavailable(message) from exc
        return call


def guarded(module, message):
    return _Guarded(module, message)
