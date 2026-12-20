"""Audit trail - housekeeping. The audit rows themselves are written by repositories.DjangoAuditStore."""
import logging

from infrastructure.audit.models import AuditEvent

logger = logging.getLogger("dbms")


def prune_old_audit(now=None):
    """Delete audit trail rows older than Settings > "Keep logs and backup files for" (Forever = keep all), like
    every other log. Runs once a day from the background threads, in slices so a large table never locks for long.
    Returns the number of rows removed."""
    from infrastructure.scheduling.selectors import retention_cutoff

    cutoff = retention_cutoff(now)
    if cutoff is None:
        return 0
    removed = 0
    while True:
        ids = list(AuditEvent.objects.filter(ts__lt=cutoff).order_by().values_list("id", flat=True)[:5000])
        if not ids:
            break
        removed += AuditEvent.objects.filter(id__in=ids).delete()[0]
    if removed:
        logger.info("Audit trail: removed %s entries older than the retention period", removed)
    return removed
