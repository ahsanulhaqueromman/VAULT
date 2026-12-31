"""Audit trail - the AuditStore port (domain/audit/ports.py) on PostgreSQL. The only module that touches
AuditEvent; it hands out AuditEntry values, never Django rows."""
from datetime import timedelta

from django.db.models import Q, Sum
from django.utils import timezone

from domain.audit.entities import AuditEntry
from infrastructure.audit.models import AuditEvent


def _entry(row):
    return AuditEntry(id=row.id, ts=row.ts, username=row.username, action=row.action, target=row.target,
                      detail=row.detail, remote_addr=row.remote_addr, occurrences=row.occurrences)


class DjangoAuditStore:
    def add(self, entry):
        AuditEvent.objects.create(username=entry.username, action=entry.action, target=entry.target,
                                  detail=entry.detail, remote_addr=entry.remote_addr, occurrences=entry.occurrences)

    def add_many(self, entries):
        AuditEvent.objects.bulk_create([
            AuditEvent(username=e.username, action=e.action, target=e.target, detail=e.detail,
                       remote_addr=e.remote_addr, occurrences=e.occurrences) for e in entries
        ])

    def recent(self, limit, exclude_actions):
        return [_entry(r) for r in AuditEvent.objects.exclude(action__in=list(exclude_actions))[:limit]]

    def recent_window(self, exclude_actions, window):
        rows = AuditEvent.objects.exclude(action__in=exclude_actions).order_by("-ts", "-pk")
        if window is None:
            return rows.count()
        return [_entry(row) for row in rows[window]]

    def last_of(self, username, action):
        row = AuditEvent.objects.filter(username=username, action=action).order_by("-id").first()
        return _entry(row) if row else None

    def last_by_username(self, usernames, action):
        # PostgreSQL DISTINCT ON selects the newest event by id, just like last_of.
        rows = (AuditEvent.objects.filter(username__in=list(usernames), action=action)
                .order_by("username", "-id").distinct("username"))
        return {row.username: _entry(row) for row in rows}

    def find(self, actions, account, q, limit, *, paging=None):
        rows = AuditEvent.objects.filter(action__in=list(actions))
        if account:
            rows = rows.filter(target__iexact=account)
        if q:
            rows = rows.filter(Q(target__icontains=q) | Q(remote_addr__icontains=q) | Q(detail__icontains=q))
        rows = rows.order_by("-id")
        if paging:
            window, pagination = paging.window(rows.count())
            return [_entry(r) for r in rows[window]], pagination
        return [_entry(r) for r in rows[:limit]]

    def counts_since(self, hours, actions, distinct_action):
        recent = AuditEvent.objects.filter(action__in=list(actions), ts__gte=timezone.now() - timedelta(hours=hours))
        # order_by(): without it the model's "-id" ordering joins the GROUP BY and every row is its own group
        counts = dict(recent.order_by().values("action").annotate(n=Sum("occurrences")).values_list("action", "n"))
        targets = recent.filter(action=distinct_action).values("target").distinct().count()
        return counts, targets
