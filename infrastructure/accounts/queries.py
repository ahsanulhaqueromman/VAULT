"""Accounts - read models for the Users page (AccountQueries port): online state, last sign-in, history.
Sign-ins come from the audit trail feature (application/audit), handed in by config/container.py."""
from core.utils import fmt_dt

from infrastructure.accounts.models import User


def first_user_id():
    """The first account (the one made at install, lowest id): it cannot be deleted, demoted or disabled."""
    return User.objects.order_by("pk").values_list("pk", flat=True).first()


ONLINE_SECONDS = 5 * 60      # a signed-in browser asks the server more often than this (live refresh)


def online_user_ids():
    """Ids of the users who are signed in right now: they have a session that has not been signed out or
    expired AND was used in the last few minutes. (A closed browser stops asking, so its user drops out
    after ONLINE_SECONDS although the session itself lives until the idle time-out or remember window.)"""
    from datetime import timedelta

    from django.conf import settings
    from django.contrib.sessions.models import Session
    from django.utils import timezone
    now, online = timezone.now(), set()
    now_ts = now.timestamp()
    for session in Session.objects.filter(expire_date__gt=now):
        try:
            data = session.get_decoded()
        except Exception:
            continue
        user_id = data.get("_auth_user_id")
        if not user_id:
            continue
        last_seen = data.get("_last_seen")
        if isinstance(last_seen, (int, float)):
            is_online = (now_ts - float(last_seen)) <= ONLINE_SECONDS
        else:
            age = settings.SESSION_REMEMBER_SECONDS if data.get("_remember") else settings.SESSION_COOKIE_AGE
            is_online = session.expire_date > now + timedelta(seconds=age - ONLINE_SECONDS)
        if is_online:
            online.add(str(user_id))
    return online


class DjangoAccountQueries:
    def __init__(self, audit):
        self.audit = audit          # application.audit.use_cases.AuditUseCases

    def user_row(self, user, online=None, first=None):
        """User as sent to the browser (never the password), including last sign-in metadata.
        `active` = the account is enabled; `online` = signed in right now; `first` = the protected first account."""
        last_event = self.audit.last_signin(user.username)
        online = online_user_ids() if online is None else online
        first = first_user_id() if first is None else first
        return {"id": user.id, "username": user.username, "role": user.role, "active": user.is_active,
                "first": user.pk == first,
                "online": user.is_active and str(user.pk) in online,
                "created": fmt_dt(user.date_joined), "last_login": fmt_dt(user.last_login),
                "last_login_ip": last_event.remote_addr or "" if last_event else ""}

    def user_rows(self):
        online, first = online_user_ids(), first_user_id()
        return [self.user_row(u, online, first) for u in User.objects.order_by("username")]

    def signin_history(self, account="", result="", q="", limit=500):
        """Rows for the Sign-in history table. result = "Signed in" | "Failed" | "Signed out" | ""."""
        out = []
        for e, label in self.audit.signin_history(account, result, q, limit):
            reason, _, browser = (e.detail or "").partition(" · ")
            out.append({"ts": fmt_dt(e.ts), "account": e.target or e.username, "result": label,
                        "reason": reason if e.action == "login.failed" else ("Inactivity" if "inactivity" in reason else ""),
                        "ip": e.remote_addr or "", "browser": browser})
        return out

    def signin_summary(self):
        return self.audit.signin_summary()
