"""Derived, expiring Session Log report index. Source data is never mutated here."""

import json
import logging
from datetime import datetime, timedelta
from itertools import chain, groupby

from django.core.serializers.json import DjangoJSONEncoder
from django.db import connection, transaction
from django.db.models import (
    Count,
    DateTimeField,
    Exists,
    IntegerField,
    Max,
    OuterRef,
    Q,
    Sum,
)
from django.db.models.fields.json import KT, KeyTextTransform
from django.db.models.functions import Cast, Coalesce
from django.utils import timezone

from domain.commandlog.syslog_parsers import AUTOSAVE_VENDORS, command_mode, saves_config
from infrastructure.commandlog.models import (
    SessionReport,
    SessionReportEvent,
    SessionReportRow,
    SyslogLoss,
)

PAGE_SIZES = (10, 25, 50, 100)
TTL = timedelta(minutes=15)
FRESH_FOR = timedelta(seconds=30)
QUEUE_LIMIT = 8
QUEUE_LOCK = 81406271
WORKER_LOCK = 81406272
logger = logging.getLogger("dbms")


def read_transaction(view=None):
    """Keep a report row lease through its page/detail assembly."""
    return transaction.atomic() if view is None else transaction.atomic(view)


def _json(value):
    return json.loads(json.dumps(value, cls=DjangoJSONEncoder))


def begin(owner_id, scope, period):
    now = timezone.now()
    return SessionReport.objects.create(owner_id=owner_id, scope=scope, period=period, expires_at=now + TTL)


def _failed(event):
    return (event.get("result") or "").strip().lower().startswith(("fail", "error", "denied", "reject", "invalid"))


def _report_event(event):
    """Include failed save attempts in the save filter without treating them as successful saves."""
    payload = {**event, "failed": _failed(event)}
    if payload["kind"] in ("change", "command"):
        mode = payload.get("mode_action") or command_mode(payload.get("command"), payload.get("vendor"))
        if mode:
            payload["mode_action"] = mode
            payload["kind"] = "command"
            if mode == "config-entry":
                payload["config_mode"] = True
    if payload["failed"] and payload["kind"] == "change":
        vendor = (event.get("vendor") or "").lower()
        if vendor not in AUTOSAVE_VENDORS and saves_config(vendor, event.get("command")):
            payload["save"] = "save"
    return _json(payload)


def append(report, sessions):
    """A caller supplies a bounded batch of whole sessions, including redacted details."""
    if report.state != "building":
        raise ValueError("Report is not building")
    rows = []
    for session in sessions:
        summary = {k: v for k, v in session.items() if k != "events"}
        events = session.get("events", ())
        summary.setdefault("event_count", len(events))
        if "mode_commands" not in summary:
            summary["mode_commands"] = sum(
                bool(e.get("mode_action") or command_mode(e.get("command"), e.get("vendor")))
                for e in events if e.get("kind") == "command"
            )
        if events:
            last = _report_event(events[-1])
            summary["latest"] = {key: last.get(key) for key in
                                 ("ts", "kind", "vendor", "result", "save", "risky", "mode_action", "config_mode")}
            summary["latest"]["failed"] = _failed(last)
            summary["latest"]["command"] = (last.get("command") or "")[:140]
            summary["latest"]["shortened"] = len(last.get("command") or "") > 140
            summary["failures"] = sum(_failed(e) for e in events)
        rows.append(
            SessionReportRow(
                report=report,
                key=session["key"],
                username=session["username"],
                username_key=session["username"].casefold(),
                device_ip=session["device_ip"],
                device=session.get("device", ""),
                sort_at=session["start"] or session["last"],
                active=session["status"] == "active",
                changes=session["changes"],
                commands=session["commands"],
                risky=session["risky"],
                summary=_json(summary),
            )
        )
    SessionReportRow.objects.bulk_create(rows, batch_size=500)
    batch = []
    for row, session in zip(rows, sessions):
        for index, event in enumerate(session.get("events", [])):
            batch.append(
                SessionReportEvent(
                    row_id=row.pk,
                    report_id=report.pk,
                    position=index,
                    occurred_at=event["ts"],
                    payload=_report_event(event),
                )
            )
            if len(batch) >= 500:
                SessionReportEvent.objects.bulk_create(batch, batch_size=500)
                batch.clear()
    if batch:
        SessionReportEvent.objects.bulk_create(batch, batch_size=500)


def _metrics():
    return dict(
        sessions=Count("id"),
        changes=Sum("changes", default=0),
        commands=Sum("commands", default=0),
        mode_commands=Sum(Cast(KT("summary__mode_commands"), IntegerField()), default=0),
        risky=Sum("risky", default=0),
        active=Count("id", filter=Q(active=True)),
        failures=Sum(Cast(KT("summary__failures"), IntegerField()), default=0),
        silent=Count("id", filter=Q(summary__event_count=0)),
    )


def _totals(rows):
    return rows.aggregate(
        **_metrics(),
        users=Count("username_key", distinct=True),
        devices=Count("device_ip", distinct=True),
        events=Sum(Cast(KT("summary__event_count"), IntegerField()), default=0),
    )


def finish(report, coverage):
    """Publish the generation only after every source group is processed."""
    # Unfiltered lists and tab switches need only the requested page after publication.
    period = {
        **report.period,
        "totals": _totals(report.rows.all()),
        "action_totals": _action_totals(_actions(report, "", "")),
    }
    SessionReport.objects.filter(pk=report.pk, state="building").update(
        state="ready", coverage=coverage, period=period, expires_at=timezone.now() + TTL
    )


def fail(report):
    SessionReport.objects.filter(pk=report.pk, state="building").update(state="failed")


def get(owner_id, report_id, scope, lock=False):
    reports = SessionReport.objects.filter(pk=report_id, owner_id=owner_id, scope=scope, expires_at__gt=timezone.now())
    report = (reports.select_for_update() if lock else reports).first()
    if lock and report and report.state == "ready" and report.expires_at < timezone.now() + TTL / 3:
        # Extend only near expiry while a reader is actively paging.
        report.expires_at = timezone.now() + TTL
        report.save(update_fields=["expires_at"])
    return report


def _matching(report, result, q, user="", device="", changes_only=False):
    """Search only redacted, indexed content. One matching command selects the whole session."""
    rows = report.rows.all()
    if user:
        rows = rows.filter(username_key=user.casefold())
    if device:
        rows = rows.filter(device_ip=device)
    if result == "changes" or changes_only:
        rows = rows.filter(changes__gt=0)
    if result == "active":
        rows = rows.filter(active=True)
    elif result == "risky":
        rows = rows.filter(risky__gt=0)
    elif result == "failed":
        rows = rows.filter(summary__failures__gt=0)
    elif result == "silent":
        rows = rows.filter(summary__event_count=0)
    elif result == "missing":
        rows = rows.filter(Q(summary__login_seen=False) | Q(summary__status="no-logout"))
    if q:
        commands = SessionReportEvent.objects.filter(_event_match(q), row_id=OuterRef("pk"))
        rows = rows.filter(
            Q(username__icontains=q)
            | Q(device_ip__icontains=q)
            | Q(device__icontains=q)
            | Q(summary__source_ip__icontains=q)
            | Exists(commands)
        )
    return rows


def _event_match(q):
    return Q(payload__command__icontains=q) | Q(payload__result__icontains=q) | Q(payload__source_ip__icontains=q)


def _actions(report, result, q, user="", device=""):
    """Only actions in the selected period. The session may include older context."""
    rows = SessionReportEvent.objects.filter(report=report, row__report=report)
    if user:
        rows = rows.filter(row__username_key=user.casefold())
    if device:
        rows = rows.filter(row__device_ip=device)
    if report.period.get("since"):
        rows = rows.filter(occurred_at__gte=report.period["since"])
    if report.period.get("until"):
        rows = rows.filter(occurred_at__lt=report.period["until"])
    if result == "changes":
        rows = rows.filter(payload__kind="change").exclude(payload__has_key="save")
    elif result == "saves":
        rows = rows.filter(payload__has_key="save")
    elif result == "view":
        rows = rows.filter(payload__kind="command").exclude(payload__has_key="mode_action")
    elif result == "mode":
        rows = rows.filter(payload__kind="command", payload__has_key="mode_action")
    elif result == "risky":
        rows = rows.filter(payload__risky=True)
    elif result == "failed":
        rows = rows.filter(payload__failed=True)
    elif result == "ambiguous":
        rows = rows.filter(payload__ambiguous_source=True)
    if q:
        rows = rows.filter(
            Q(row__username__icontains=q)
            | Q(row__device_ip__icontains=q)
            | Q(row__device__icontains=q)
            | Q(row__summary__source_ip__icontains=q)
            | _event_match(q)
        )
    return rows.order_by("-occurred_at", "-id")


def _action_values(rows):
    return rows.values(
        "row_id",
        "position",
        "payload",
        "row__username",
        "row__device_ip",
        "row__device",
        session_source=KeyTextTransform("source_ip", "row__summary"),
    )


def _action(row):
    event = row["payload"]
    return {
        **event,
        "report_row_id": row["row_id"],
        "position": row["position"],
        "username": event.get("username") or row["row__username"],
        "device": row["row__device"],
        "device_ip": row["row__device_ip"],
        "source_ip": event.get("source_ip") or row["session_source"] or "",
        "session_source": bool(not event.get("source_ip") and row["session_source"]),
    }


def export_actions(report, result, q, user="", device=""):
    for row in _action_values(_actions(report, result, q, user, device)).iterator(chunk_size=500):
        yield _action(row)


def _action_totals(rows):
    return rows.aggregate(
        events=Count("id"),
        sessions=Count("row_id", distinct=True),
        users=Count("row__username_key", distinct=True),
        devices=Count("row__device_ip", distinct=True),
        risky=Count("id", filter=Q(payload__risky=True)),
        failures=Count("id", filter=Q(payload__failed=True)),
    )


def _command_matches(report, result, q, user, device):
    rows = _actions(report, result, q, user, device)
    totals = report.period.get("action_totals") if not (result or q or user or device) else None
    if totals is None:
        totals = _action_totals(rows)
    return rows, totals


def _action_page(report, number, size, result, q, user, device):
    rows, totals = _command_matches(report, result, q, user, device)
    pages = max(1, (totals["events"] + size - 1) // size)
    number = max(1, min(number, pages))
    selected = _action_values(rows)[(number - 1) * size : number * size]
    return {
        "report": report.pk,
        "coverage": report.coverage,
        "totals": totals,
        "total": totals["events"],
        "page": number,
        "size": size,
        "pages": pages,
        "actions": [_action(row) for row in selected],
    }


def page(
    report,
    number=1,
    size=10,
    result="",
    user="",
    device="",
    group="session",
    focus="",
    q="",
    changes_only=False,
    printing=False,
):
    if report.state != "ready":
        raise ValueError("Report is not ready")
    size = size if size in PAGE_SIZES else 10
    if group == "action":
        return _action_page(report, number, size, result, q, user, device)
    if group == "command_sessions":
        # Page whole logins, even when hundreds of matching commands belong to just one.
        matches, totals = _command_matches(report, result, q, user, device)
        rows = report.rows.filter(pk__in=matches.order_by().values("row_id"))
    else:
        rows = _matching(report, result, q, user, device, changes_only)
        totals = report.period.get("totals") if not (q or result or user or device or changes_only) else None
        if totals is None:
            totals = _totals(rows)
    grouped = group in ("user", "device")
    total = totals[group + "s"] if grouped else totals["sessions"]
    pages = max(1, (total + size - 1) // size)
    data = {
        "total": total,
        "totals": totals,
        "pages": pages,
        "size": size,
        "report": report.pk,
        "coverage": report.coverage,
        "sessions": [],
    }
    if grouped:
        field, peer = ("username_key", "device_ip") if group == "user" else ("device_ip", "username_key")
        # A single GROUP BY includes the peer count and last activity for every visible card.
        last = Coalesce(
            Cast(KT("summary__end"), DateTimeField()), Cast(KT("summary__last"), DateTimeField()), "sort_at"
        )
        ordered = (
            rows.values(field)
            .annotate(
                live=Max(Cast("active", IntegerField())),
                **_metrics(),
                peer_count=Count(peer, distinct=True),
                last=Max(last),
                name=Max("username" if group == "user" else "device"),
            )
            .order_by("-live", "-last", field)
        )
        if focus:
            target = ordered.filter(**{field: focus.casefold() if group == "user" else focus}).first()
            if target:
                before = ordered.filter(
                    Q(live__gt=target["live"])
                    | Q(live=target["live"], last__gt=target["last"])
                    | Q(live=target["live"], last=target["last"], **{field + "__lt": target[field]})
                ).count()
                number = before // size + 1
    else:
        ordered = rows.order_by("-active", "-sort_at", "-id")
        if focus:
            target = ordered.filter(key=focus).first()
            if target:
                before = ordered.filter(
                    Q(active__gt=target.active)
                    | Q(active=target.active, sort_at__gt=target.sort_at)
                    | Q(active=target.active, sort_at=target.sort_at, id__gt=target.id)
                ).count()
                number = before // size + 1
    number = data["page"] = max(1, min(number, pages))
    selected = ordered[(number - 1) * size : number * size]
    if grouped:
        data["groups"] = [{**r, "key": r[field], "name": r["name"] or r[field]} for r in selected]
    else:
        items = data["sessions"] = [
            {**summary, "report_row_id": pk} for pk, summary in selected.values_list("pk", "summary")
        ]
        if printing and group != "command_sessions" and totals["sessions"] <= 500 and totals["events"] <= 20000:
            by_id = {s["report_row_id"]: s for s in items}
            for s in items:
                s["events"] = []
            events = SessionReportEvent.objects.filter(row_id__in=by_id).order_by("row_id", "position")
            for pk, payload in events.values_list("row_id", "payload").iterator(chunk_size=500):
                by_id[pk]["events"].append(payload)
    return data


def prune_expired(now=None):
    """Only expire generated index rows, never CommandEvent or RADIUS records."""
    now = now or timezone.now()
    expired = SessionReport.objects.filter(expires_at__lt=now).exclude(state="building")
    for pk in expired.values_list("id", flat=True).iterator(chunk_size=100):
        with transaction.atomic():
            report = (
                SessionReport.objects.select_for_update(skip_locked=True)
                .filter(pk=pk, expires_at__lt=now)
                .exclude(state="building")
                .first()
            )
            if report:
                # Bound Django's cascading delete collector for large histories.
                while ids := list(report.rows.order_by("id").values_list("id", flat=True)[:1000]):
                    report.rows.filter(pk__in=ids).delete()
                report.delete()


def build(report, session_log, *, since, until, now, q="", device="", include_open=False):
    """Publish only once reconstruction has completed. Partial sources are explicit coverage metadata."""
    unavailable = set()
    truncated = False
    try:
        for batch in session_log.report_batches(
            since=since, until=until, now=now, q=q, device=device, include_open=include_open
        ):
            unavailable.update(batch.get("unavailable", ()))
            truncated = truncated or batch.get("truncated", False)
            rows = batch["sessions"]
            counts, seen = {}, {}
            for row in rows:
                key = (row["username"].casefold(), row["device_ip"])
                counts[key] = counts.get(key, 0) + 1
            for row in reversed(rows):
                key = (row["username"].casefold(), row["device_ip"])
                seen[key] = seen.get(key, 0) + 1
                row.update(no=seen[key], of=counts[key])
            for start in range(0, len(rows), 500):
                append(report, rows[start : start + 500])
        losses = SyslogLoss.objects.filter(recorded_at__lt=until or now)
        if since:
            losses = losses.filter(recorded_at__gte=since)
        dropped = losses.aggregate(n=Sum("dropped", default=0))["n"]
        finish(report, {
            "complete": not (unavailable or truncated or dropped),
            "unavailable": sorted(unavailable), "truncated": truncated, "dropped": dropped,
        })
    except Exception:
        fail(report)
        raise


def scope_key(period):
    # A search or filter is a query against a snapshot, never a new reconstruction.
    return "sessions-v5:" + str(period["hours"] or (period["from"] + "/" + period["to"]))


def request_report(owner_id, scope, period, refresh=False):
    """Reuse a stable generation, with bounded queued work across application workers."""
    now = timezone.now()
    with transaction.atomic():
        with connection.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", [QUEUE_LOCK])
        recent = SessionReport.objects.filter(owner_id=owner_id, scope=scope, expires_at__gt=now).filter(
            Q(state__in=("queued", "building")) | Q(state="ready", created_at__gte=now if refresh else now - FRESH_FOR)
        )
        existing = recent.order_by("-created_at").first()
        if existing:
            return existing
        if SessionReport.objects.filter(state__in=("queued", "building"), expires_at__gt=now).count() >= QUEUE_LIMIT:
            return None
        return SessionReport.objects.create(
            owner_id=owner_id, scope=scope, period=period, state="queued", expires_at=now + TTL
        )


def run_next(session_log):
    """One report generator at a time across all PostgreSQL-connected VAULT workers."""
    with connection.cursor() as cur:
        cur.execute("SELECT pg_try_advisory_lock(%s)", [WORKER_LOCK])
        acquired = cur.fetchone()[0]
    if not acquired:
        return False
    try:
        with transaction.atomic():
            # Only one worker holds the global lock; any existing building generation is orphaned.
            SessionReport.objects.filter(state="building").update(state="failed", expires_at=timezone.now() + TTL)
            report = (
                SessionReport.objects.select_for_update(skip_locked=True)
                .filter(state="queued", expires_at__gt=timezone.now())
                .order_by("created_at")
                .first()
            )
            if not report:
                return False
            report.state = "building"
            report.expires_at = timezone.now() + timedelta(hours=1)
            report.save(update_fields=["state", "expires_at"])
        p = report.period
        try:
            build(
                report,
                session_log,
                since=datetime.fromisoformat(p["since"]),
                until=datetime.fromisoformat(p["until"]),
                now=datetime.fromisoformat(p["now"]),
                include_open=p.get("include_open", False),
            )
        except Exception as exc:
            logger.warning("Session report build failed (%s)", type(exc).__name__)
            fail(report)
        return True
    finally:
        with connection.cursor() as cur:
            cur.execute("SELECT pg_advisory_unlock(%s)", [WORKER_LOCK])


def detail(
    report, row_id, number=1, size=100, changes_only=False, locate="", *,
    command_filter=None, q="", locate_match=False,
):
    if report.state != "ready":
        return None
    row = report.rows.filter(pk=row_id).first()
    if row is None:
        return None
    size = size if size in (50, 100, 200) else 100
    events = row.event_rows.order_by("position")
    total = row.summary.get("event_count")
    if changes_only:
        events = events.filter(payload__kind="change")
        total = events.count()
    if total is None:
        total = events.count()
    if command_filter is not None:
        # Highlight only the matching positions without excluding earlier context or repeated lines.
        matches = _actions(report, command_filter, q).filter(row_id=row_id)
        events = events.annotate(matched=Exists(matches.filter(pk=OuterRef("pk"))))
    if locate_match or locate:
        # Jump once on open. Subsequent explicit page selections stay where the reader put them.
        found = events.filter(matched=True) if command_filter is not None else events.filter(_event_match(locate))
        match = found.values_list("position", flat=True).first()
        if match is not None:
            index = events.filter(position__lt=match).count() if changes_only else match
            number = index // size + 1
    pages = max(1, (total + size - 1) // size)
    number = max(1, min(number, pages))
    selected = events[(number - 1) * size : number * size]
    if command_filter is None:
        payloads = list(selected.values_list("payload", flat=True))
    else:
        payloads = [{**payload, "matched": flag} for payload, flag in selected.values_list("payload", "matched")]
    return {
        **row.summary,
        "events": payloads,
        "report_row_id": row_id,
        "event_page": number,
        "event_pages": pages,
        "event_total": total,
        "event_size": size,
    }


def export_rows(report, result="", q="", user="", device=""):
    """One ordered, streaming left join also includes sessions with no commands."""
    rows = _matching(report, result, q, user, device).order_by("-active", "-sort_at", "-id", "event_rows__position")
    records = rows.values_list("pk", "summary", "event_rows__payload").iterator(chunk_size=250)
    for _, group in groupby(records, key=lambda record: record[0]):
        _, summary, first = next(group)
        yield summary, chain(() if first is None else (first,), (record[2] for record in group))


def export_lease(report):
    until = timezone.now() + timedelta(hours=1)
    if report.expires_at < until:
        SessionReport.objects.filter(pk=report.pk).update(expires_at=until)
