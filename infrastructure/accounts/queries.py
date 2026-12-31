"""Accounts - read models for the Users page (AccountQueries port): online state, last sign-in, history.
Sign-ins come from the audit trail feature (application/audit), handed in by config/container.py."""
from core.utils import fmt_dt

from infrastructure.accounts.models import User


def first_user_id():
    """The first account (the one made at install, lowest id): it cannot be deleted, demoted or disabled."""
    return User.objects.order_by("pk").values_list("pk", flat=True).first()


ONLINE_SECONDS = 5 * 60      # a signed-in browser asks the server more often than this (live refresh)


def active_sessions_by_user(users):
    """One entry per recently seen, valid browser session, not per IP or audit event.

    Legacy sessions remain visible with unknown source details until their next request.
    The same idle/absolute limits as the request guard apply; no raw session key is returned.
    """
    from datetime import datetime, timedelta, timezone as utc
    from django.conf import settings
    from django.contrib.sessions.models import Session
    from django.utils import timezone
    from django.utils.crypto import constant_time_compare
    from domain.accounts.rules import SESSION_ABSOLUTE_MAX_SECONDS, idle_expired, remembered_session_allowed, session_expired

    now = timezone.now()
    now_ts = now.timestamp()
    enabled = {str(u.pk): u for u in users if u.is_active}
    hashes = {}
    online = {}
    for session in Session.objects.filter(expire_date__gt=now).iterator():
        try:
            data = session.get_decoded()
            user_id = str(data.get("_auth_user_id", ""))
            user = enabled.get(user_id)
            if user is None or data.get("_auth_user_backend") not in settings.AUTHENTICATION_BACKENDS:
                continue
            if user_id not in hashes:
                hashes[user_id] = [user.get_session_auth_hash(), *user.get_session_auth_fallback_hash()]
            if not any(constant_time_compare(data.get("_auth_user_hash", ""), h) for h in hashes[user_id]):
                continue
            remember = bool(data.get("_remember"))
            created = data.get("_created_at")
            last_seen = data.get("_last_seen")
            if not isinstance(last_seen, (int, float)):
                age = settings.SESSION_REMEMBER_SECONDS if remember else settings.SESSION_COOKIE_AGE
                last_seen = (session.expire_date - timedelta(seconds=age)).timestamp()
            if not 0 <= now_ts - last_seen <= ONLINE_SECONDS:
                continue
            activity = data.get("_last_activity") or last_seen
            if ((remember and not remembered_session_allowed(user.role))
                    or idle_expired(activity, now_ts, remember, settings.SESSION_MINUTES * 60)
                    or session_expired(created, now_ts, remember, remember_days=settings.SESSION_REMEMBER_DAYS,
                                       standard_max_seconds=getattr(settings, "SESSION_ABSOLUTE_MAX_SECONDS", SESSION_ABSOLUTE_MAX_SECONDS))):
                continue
            source = data.get("_session_source")
            source = source if isinstance(source, dict) else {}
            online.setdefault(user_id, []).append({
                "ip": str(source.get("ip") or "")[:100],
                "browser": str(source.get("browser") or "")[:100],
                "last_seen": fmt_dt(datetime.fromtimestamp(last_seen, tz=utc.utc)),
            })
        except (ValueError, TypeError, OverflowError, AttributeError):
            continue
    for sessions in online.values():
        sessions.sort(key=lambda s: (s["last_seen"], s["ip"], s["browser"]), reverse=True)
    return online


class DjangoAccountQueries:
    def __init__(self, audit):
        self.audit = audit          # application.audit.use_cases.AuditUseCases

    def user_row(self, user, online, first, last_event):
        """User as sent to the browser (never the password), including last sign-in metadata.
        `active` = the account is enabled; `online` = signed in right now; `first` = the protected first account."""
        return {"id": user.id, "username": user.username, "role": user.role, "active": user.is_active,
                "first": user.pk == first,
                "online": user.is_active and bool(online.get(str(user.pk))),
                "active_sessions": online.get(str(user.pk), []),
                "created": fmt_dt(user.date_joined), "last_login": fmt_dt(user.last_login),
                "last_login_ip": last_event.remote_addr or "" if last_event else ""}

    def user_rows(self):
        first = first_user_id()
        users = list(User.objects.order_by("username"))
        online = active_sessions_by_user(users)
        events = self.audit.last_signins(u.username for u in users)
        return [self.user_row(u, online, first, events.get(u.username)) for u in users]

    def signin_history(self, account="", result="", q="", limit=500, *, paging=None):
        """Rows for the Sign-in history table. result = "Signed in" | "Failed" | "Signed out" | ""."""
        out = []
        entries = self.audit.signin_history(account, result, q, limit, paging=paging)
        if paging:
            entries, meta = entries
        for e, label in entries:
            reason, _, browser = (e.detail or "").partition(" · ")
            out.append({"id": e.id, "ts": fmt_dt(e.ts), "account": e.target or e.username, "result": label,
                        "occurrences": e.occurrences,
                        "reason": reason if e.action in ("login.failed", "login.blocked") else ("Inactivity" if "inactivity" in reason else ""),
                        "ip": e.remote_addr or "", "browser": browser})
        return (out, meta) if paging else out

    def signin_summary(self):
        return self.audit.signin_summary()
