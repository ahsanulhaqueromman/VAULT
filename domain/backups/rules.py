"""Backups - rules: what the Backups screens may ask for (device lists, list sizes, report periods), who sees
the configuration lines in a change report, and how the audit trail and the top-bar notifications are put
together. Pure Python; a bad value raises domain.shared.errors.ValidationError with a message for the person."""
from datetime import datetime, timedelta

from domain.backups import secret_masking
from domain.shared.errors import ValidationError

REPORT_MONTHS = {1: 30, 3: 91, 6: 182, 12: 365}     # change report: months -> days back from now
SUMMARY_PERIODS = {"weekly": 7, "monthly": 30}      # summary PDF: label -> days back from now
SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}


# ---------- what may be asked for ----------
def limit(value, default, maximum):
    """?limit= -> a number from 1 to `maximum` (`default` when not given)."""
    try:
        return min(max(int(value if value is not None else default), 1), maximum)
    except (TypeError, ValueError):
        raise ValidationError("limit must be a number")


def device_ids(raw):
    """The "ids" of Back up now: a list of device numbers; none = every device."""
    if raw is None:
        return []
    if not isinstance(raw, list) or any(not isinstance(i, int) or isinstance(i, bool) for i in raw):
        raise ValidationError("ids must be a list of integer device IDs")
    return raw


def names(raw):
    """The backup folders picked on the Backups screen (a list of names; anything else = none)."""
    return [n for n in raw if isinstance(n, str)] if isinstance(raw, list) else []


def summary_period(value):
    if value not in SUMMARY_PERIODS:
        raise ValidationError("Choose weekly or monthly")
    return value


def month_range(from_month, to_month, tz):
    """("2026-01", "2026-03") -> (1 Jan 2026 00:00, 31 Mar 2026 23:59:59) in `tz`."""
    try:
        start = datetime.strptime(from_month or "", "%Y-%m").replace(tzinfo=tz)
        last = datetime.strptime(to_month or "", "%Y-%m").replace(tzinfo=tz)
        nxt = last.replace(year=last.year + 1, month=1) if last.month == 12 else last.replace(month=last.month + 1)
    except (TypeError, ValueError):
        raise ValidationError("Choose both a start month and an end month")
    end = nxt - timedelta(seconds=1)
    if end < start:
        raise ValidationError("Choose a valid month range: the start month must not be after the end month")
    return start, end


def report_window(months, from_month, to_month, now):
    """The change report's period: {"start", "end"} for a month range (?from=&to=), else {"months"} for the
    last 1, 3, 6 or 12 months. `now` is aware, in local time."""
    if from_month or to_month:
        start, end = month_range(from_month, to_month, now.tzinfo)
        if start > now:
            raise ValidationError("The start month is in the future; there are no backups to report yet")
        return {"start": start, "end": end}
    try:
        months = int(months if months is not None else 1)
    except (TypeError, ValueError):
        months = 0
    if months not in REPORT_MONTHS:
        raise ValidationError("Choose a period of 1, 3, 6 or 12 months")
    return {"months": months}


# ---------- who sees configuration lines ----------
def protect_previews(report, can_read, masked):
    """A change report as a person may see it. Viewers may not read configurations (the Backups screen needs
    Operator), so they get the counts only: the changed lines can hold password hashes and SNMP communities.
    Operators see them with the secrets hidden; administrators see them as saved."""
    if not can_read:
        report["preview_hidden"] = True
    for row in report["devices"]:
        for change in row["timeline"]:
            premasked = change.pop("masked_preview", None)
            if not can_read:
                change["preview"] = []
            elif masked:
                change["preview"] = list(premasked) if premasked is not None else secret_masking.mask_lines(change["preview"])
    return report


# ---------- audit trail ----------
def audit_trail(panel, radius, limit_):
    """The panel's own audit entries and the RADIUS pages' ones (AuditEntry values) in one list, newest first,
    each with an id that says where it came from ("p12", "r7")."""
    rows = [_trail_row(e, "p", "Panel") for e in panel] + [_trail_row(e, "r", "RADIUS") for e in radius]
    rows.sort(key=lambda r: r["when"], reverse=True)
    return rows[:limit_]


def _trail_row(entry, prefix, area):
    return {"when": entry.ts, "id": f"{prefix}{entry.id}", "username": entry.username, "action": entry.action,
            "target": entry.target, "detail": entry.detail, "remote_addr": entry.remote_addr, "area": area}


# ---------- notifications ----------
def limit_notice(violations):
    """The top-bar notice for RADIUS users who logged in outside their devices (None when there are none)."""
    users = sorted({v["username"] for v in violations})
    if not users:
        return None
    more = f" and {len(users) - 5} more" if len(users) > 5 else ""
    return {"key": "radius-limit", "severity": "warning", "icon": "shield", "count": len(users),
            "title": f"Device limits not enforced for {len(users)} RADIUS user{'s' if len(users) != 1 else ''}",
            "detail": ", ".join(users[:5]) + more, "page": "radius-audit"}


def by_severity(items):
    """Critical first, then warnings, then information (the order of equal ones is kept)."""
    return sorted(items, key=lambda i: SEVERITY_ORDER.get(i["severity"], 3))
