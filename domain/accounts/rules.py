"""Accounts - rules for names, passwords, lockout limits and who may change which account. Pure Python."""
import re

from domain.accounts.entities import ADMIN, ROLE_LEVEL, VIEWER
from domain.shared.errors import PermissionDenied, ValidationError

PASSWORD_MAX = 128
# sign-in lockout (5 minutes): per client + username, per client address, per username across addresses
MAX_FAILS, LOCK_SECONDS = 5, 300
MAX_FAILS_PER_IP = 4             # 4 wrong passwords from one address block that address (any username)
MAX_FAILS_PER_ACCOUNT = 15       # distributed brute force on one account
# A browser that once signed in as a user is "known" for that user: the address block above does not stop it
# (colleagues behind one office NAT address are not locked out by someone else's guessing), and its own
# mistakes do not count towards the address block. The per-username limits still apply to it.
KNOWN_BROWSER_DAYS = 180
DEFAULT_REMEMBER_DAYS = 7
SESSION_ABSOLUTE_MAX_SECONDS = 24 * 60 * 60


def remembered_session_allowed(role: str) -> bool:
    """Only read-only portal accounts may use persistent sign-in."""
    return role == VIEWER


def session_expiry_seconds(remember: bool, remember_days: int = DEFAULT_REMEMBER_DAYS) -> int:
    """Cookie lifetime in seconds: multi-day persistence when remembered, 0 (browser session) otherwise."""
    if not remember:
        return 0
    return max(1, int(remember_days)) * 86400


def session_absolute_max_seconds(
    remember: bool,
    remember_days: int = DEFAULT_REMEMBER_DAYS,
    standard_max_seconds: int = SESSION_ABSOLUTE_MAX_SECONDS,
) -> int:
    """Server-side maximum session age in seconds (7 days when remembered, 24h for standard sessions)."""
    if remember:
        return max(1, int(remember_days)) * 86400
    return int(standard_max_seconds or 0)


def idle_expired(last_activity, now, remember, idle_seconds):
    """Polling may update online presence but must not extend an unattended standard session."""
    return not remember and int(now) - int(last_activity) >= idle_seconds


def session_expired(
    created_at,
    now: int,
    remember: bool,
    remember_days: int = DEFAULT_REMEMBER_DAYS,
    standard_max_seconds: int = SESSION_ABSOLUTE_MAX_SECONDS,
) -> bool:
    """True when the session has exceeded its server-side lifetime."""
    if created_at is None:
        return False
    max_age = session_absolute_max_seconds(
        remember, remember_days=remember_days, standard_max_seconds=standard_max_seconds
    )
    return bool(max_age and (int(now) - int(created_at)) > max_age)


def address_can_be_blocked(address):
    """False for 127.0.0.1 / ::1 (the server itself, or a proxy that hid the visitor): blocking it would lock
    everyone out, so it keeps only the per-username limits. Also False for text that is not an address."""
    import ipaddress
    try:
        ip = ipaddress.ip_address((address or "").strip().split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return not ip.is_loopback
    except ValueError:
        return False


def username_problem(username):
    """Error text for an invalid username, or '' when it is fine."""
    if not isinstance(username, str):
        return "Username must be text"
    ok = re.fullmatch(r"[A-Za-z0-9._-]{3,32}", username or "")
    return "" if ok else "Username must be 3-32 characters: letters, numbers, dot, dash or underscore"


def basic_password_problem(password):
    """The checks every password gets before the strength policy (PasswordPolicy port)."""
    if not isinstance(password, str):
        return "Password must be text"
    if not password or not password.strip():
        return "Password cannot be empty or whitespace"
    if len(password) > PASSWORD_MAX:
        return "Password is too long"
    return ""


def require_role(role):
    if not isinstance(role, str) or role not in ROLE_LEVEL:
        raise ValidationError("Choose a valid role", field="role")


def check_update(target, actor, role, active, password_given, first_id):
    """May `actor` give `target` this role / active flag (and a new password)? Raises when not."""
    require_role(role)
    if not isinstance(active, bool):
        raise ValidationError("active must be a boolean")
    if target.is_superuser and not actor.is_superuser:
        raise PermissionDenied("Only a superuser can modify a superuser account")
    if target.is_superuser and role != ADMIN:
        raise ValidationError("A superuser account must keep the Administrator role")
    changes_access = role != target.role or not active
    if target.id == actor.id and changes_access:
        raise ValidationError("You cannot change your own role or disable your own account")
    if target.id == first_id and changes_access:
        raise ValidationError("The first account cannot be demoted or disabled")
    if password_given:
        if target.id == actor.id:
            raise ValidationError("Use Change password in your account menu to change your own password")
        if target.id == first_id and not actor.is_superuser:
            raise PermissionDenied("Only a superuser can reset the first account's password")


def check_delete(target, actor, first_id):
    if target.id == actor.id:
        raise ValidationError("You cannot delete your own account")
    if target.is_superuser and not actor.is_superuser:
        raise PermissionDenied("Only a superuser can delete a superuser account")
    if target.id == first_id:
        raise ValidationError("The first account cannot be deleted")


def keeps_an_admin(current, new_role, new_active, other_active_admins):
    """Raise when this change would leave no active administrator."""
    if current.is_active_admin and (new_role != ADMIN or not new_active) and other_active_admins == 0:
        raise ValidationError("At least one active administrator is required")
