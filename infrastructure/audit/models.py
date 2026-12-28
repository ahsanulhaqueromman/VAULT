from django.db import models
from django.utils import timezone


class AuditEvent(models.Model):
    """Append-only record of security-relevant actions (domain.audit.entities.AuditEntry).

    The table keeps the name it had when the audit trail was part of the backups app: moving the model to
    this app changed only Django's bookkeeping (migrations backups 0002 / audit 0001), not the data."""
    ts = models.DateTimeField(default=timezone.now, db_index=True)
    username = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=80, db_index=True)
    target = models.CharField(max_length=255, blank=True)
    detail = models.TextField(blank=True)
    remote_addr = models.GenericIPAddressField(null=True, blank=True)
    occurrences = models.PositiveBigIntegerField(default=1, db_default=1)

    class Meta:
        db_table = "backups_auditevent"
        ordering = ["-id"]

    def __str__(self):
        return f"{self.ts:%Y-%m-%d %H:%M} {self.username} {self.action}"
