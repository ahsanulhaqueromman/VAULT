"""Audit trail - use cases: record an action, read the administrative trail and the sign-in history.

Every feature records through here (presentation/shared/audit.py turns a request into the who and from where).
They talk to the outside only through the AuditStore port, so the unit tests run them against an in-memory
store. Presentation and the accounts feature get an instance from config/container.py.
"""
from domain.audit import rules
from application.audit.blocked import BlockedAudit


class AuditUseCases:
    def __init__(self, store):
        self.store = store
        self.blocked = BlockedAudit(store)

    # ---------- write ----------
    def record(self, username, action, target="", detail="", remote_addr=None):
        """Append one entry. Never pass passwords or raw device configurations."""
        entry = rules.entry(username, action, target, detail, remote_addr)
        if action == "login.blocked":
            self.blocked.record(entry)
        else:
            self.store.add(entry)

    def flush_blocked(self, force=False):
        self.blocked.flush(force)

    # ---------- reads ----------
    def recent(self, limit):
        """Newest entries of the administrative trail (Activity Logs). Sign-ins are left out: they have their
        own list (User Management -> Sign-in history)."""
        return self.store.recent(rules.bounded(limit), exclude_actions=rules.SIGNIN_ACTIONS)

    def recent_window(self, window):
        return self.store.recent_window(rules.SIGNIN_ACTIONS, window)

    def last_signin(self, username):
        """The newest successful sign-in of this user, or None."""
        return self.store.last_of(username, "login.success")

    def last_signins(self, usernames):
        """Newest successful sign-in per exact username, omitting accounts without history."""
        return self.store.last_by_username(usernames, "login.success")

    def signin_history(self, account="", result="", q="", limit=500, *, paging=None):
        """Sign-ins, failed attempts and sign-outs, newest first. result = "Signed in" | "Failed" |
        "Blocked" | "Signed out" | "" (all). Each row: the entry and its result label."""
        self.flush_blocked()
        wanted = rules.signin_action(result)
        actions = [wanted] if wanted else list(rules.SIGNIN_ACTIONS)
        args = actions, (account or "").strip(), (q or "").strip()[:100], rules.bounded(limit)
        if paging:
            rows, meta = self.store.find(*args, paging=paging)
            return [(e, rules.SIGNIN_ACTIONS[e.action]) for e in rows], meta
        rows = self.store.find(*args)
        return [(e, rules.SIGNIN_ACTIONS[e.action]) for e in rows]

    def signin_summary(self, hours=24):
        """{signins_24h, failed_24h, accounts_24h} for the Sign-in history cards."""
        self.flush_blocked()
        counts, accounts = self.store.counts_since(hours, list(rules.SIGNIN_ACTIONS), "login.success")
        return {"signins_24h": counts.get("login.success", 0), "failed_24h": counts.get("login.failed", 0),
                "blocked_24h": counts.get("login.blocked", 0), "accounts_24h": accounts}
