"""Audit trail - rules: what an entry may hold, and what counts as a sign-in. Pure Python."""
import ipaddress
import re

from domain.audit.entities import AuditEntry

USERNAME_MAX, ACTION_MAX, TARGET_MAX, DETAIL_MAX = 150, 80, 255, 2000
RECENT_MAX = 5000                   # most entries one read returns
# sign-in actions and how the Sign-in history names them; they are kept out of the administrative trail
SIGNIN_ACTIONS = {"login.success": "Signed in", "login.failed": "Failed", "login.blocked": "Blocked", "logout": "Signed out"}
# control characters and line / paragraph separators: a value must not start a fake line in an export or log
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]+")


def clean(value, limit):
    """One line of plain text, at most `limit` characters."""
    return _CONTROL.sub(" ", "" if value is None else str(value)).strip()[:limit]


def address(value):
    """The client address when it is a valid IP address, else None (never a header someone typed)."""
    value = (value or "").strip().split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def entry(username, action, target="", detail="", remote_addr=None):
    """A clean AuditEntry: every field one line and within its column's length."""
    return AuditEntry(username=clean(username, USERNAME_MAX), action=clean(action, ACTION_MAX),
                      target=clean(target, TARGET_MAX), detail=clean(detail, DETAIL_MAX),
                      remote_addr=address(remote_addr))


def bounded(limit):
    """A read size between 1 and RECENT_MAX."""
    try:
        return min(max(int(limit), 1), RECENT_MAX)
    except (TypeError, ValueError):
        return 1


def signin_action(result_label):
    """"Signed in" / "Failed" / "Signed out" -> its action; "" for anything else (= every sign-in action)."""
    return {label: action for action, label in SIGNIN_ACTIONS.items()}.get(result_label or "", "")
