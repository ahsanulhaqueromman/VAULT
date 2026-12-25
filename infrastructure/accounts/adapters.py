"""Accounts - adapters for the ports in domain/accounts/ports.py (Django auth, sessions, cache, transactions)."""
import re
import threading
import zlib
from contextlib import ExitStack, contextmanager

from django.contrib.auth.hashers import check_password as check_hash
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.contrib.sessions.models import Session
from django.core.cache import InvalidCacheBackendError, cache, caches
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError
from django.utils import timezone

from domain.accounts import rules
from domain.accounts.entities import ADMIN, UserAccount
from domain.shared.errors import Conflict, NotFound
from infrastructure.accounts.models import User

_DUMMY_HASH = make_password("not-a-real-password")      # keeps timing equal for unknown usernames
_MUTEX = threading.Lock()
# Sign-in attempts for one username, or from one address, are checked one at a time. A fixed set of locks
# (picked by a hash) keeps memory flat however many names an attacker tries. The web server is one process
# (manage.py serve: waitress threads), so process-local locks cover every request.
_ATTEMPT_LOCKS = [threading.Lock() for _ in range(64)]


def to_entity(row):
    return UserAccount(id=row.pk, username=row.username, role=row.role, is_active=row.is_active,
                       is_superuser=row.is_superuser, date_joined=row.date_joined, last_login=row.last_login)


class DjangoUserRepository:
    def get(self, user_id):
        row = User.objects.filter(pk=user_id).first()
        return to_entity(row) if row else None

    def find(self, username):
        row = User.objects.filter(username__iexact=username).first() if isinstance(username, str) else None
        return to_entity(row) if row else None

    def any_exists(self):
        return User.objects.exists()

    def first_user_id(self):
        return User.objects.order_by("pk").values_list("pk", flat=True).first()

    def create(self, username, password, role, is_active=True):
        if User.objects.filter(username__iexact=username).exists():
            raise Conflict("That username already exists", field="username")
        try:
            return to_entity(User.objects.create_user(username=username, password=password, role=role,
                                                      is_active=is_active))
        except IntegrityError:
            raise Conflict("That username already exists", field="username")

    def lock(self, user_id):
        row = User.objects.select_for_update().filter(pk=user_id).first()
        if row is None:
            raise NotFound("User not found")
        return to_entity(row)

    def save(self, user, password=None):
        row = User.objects.get(pk=user.id)
        row.role, row.is_active = user.role, user.is_active
        if password:
            row.set_password(password)
        row.save()

    def delete(self, user_id):
        User.objects.filter(pk=user_id).delete()

    def other_active_admins(self, user_id):
        return User.objects.filter(role=ADMIN, is_active=True).exclude(pk=user_id).count()


class DjangoPasswordChecker:
    def verify(self, user_id, password):
        stored = User.objects.filter(pk=user_id).values_list("password", flat=True).first() if user_id else None
        return bool(check_hash(password, stored or _DUMMY_HASH)) and stored is not None

    def strength_problem(self, password, username):
        """AUTH_PASSWORD_VALIDATORS: 12+ characters, not common, not all digits, not like the username."""
        try:
            validate_password(password, user=User(username=username))
        except DjangoValidationError as e:
            return " ".join(e.messages)
        return ""


def _clean_name(username):
    # the name comes straight from the sign-in form: keep cache keys short and free of odd characters
    return re.sub(r"[^a-z0-9._@-]", "_", (username or "").lower())[:64]


def _cache(alias):
    try:
        return caches[alias]
    except InvalidCacheBackendError:
        return cache


def _fail_cache():
    return _cache("throttle")


def _lock_cache():
    return _cache("throttle_locks")


def _bump(fail_key, lock_key, threshold):
    fails = _fail_cache()
    if fails.add(fail_key, 1, rules.LOCK_SECONDS):
        count = 1
    else:
        try:
            count = fails.incr(fail_key)
        except ValueError:
            fails.set(fail_key, 1, rules.LOCK_SECONDS)
            count = 1
    if count >= threshold:
        _lock_cache().set(lock_key, 1, rules.LOCK_SECONDS)
        fails.delete(fail_key)


class CacheLoginThrottle:
    """Lockout counters in Django's cache (limits from domain.accounts.rules)."""

    def _key(self, ip, username):
        return f"login-fail:{ip}:{_clean_name(username)}"

    @contextmanager
    def attempt(self, ip, username):
        """Hold the locks of this username and this address while one sign-in is checked and counted.
        Locks are always taken in index order, so two attempts can never wait for each other."""
        slots = sorted({zlib.crc32(f"u:{_clean_name(username)}".encode()) % len(_ATTEMPT_LOCKS),
                        zlib.crc32(f"a:{ip}".encode()) % len(_ATTEMPT_LOCKS)})
        with ExitStack() as stack:
            for slot in slots:
                stack.enter_context(_ATTEMPT_LOCKS[slot])
            yield

    def is_locked(self, ip, username, known_browser=False):
        name = _clean_name(username)
        locks = _lock_cache()
        return (locks.get(self._key(ip, username) + ":locked") is not None
                or (not known_browser and locks.get(f"login-ip-locked:{ip}") is not None)
                or (bool(name) and locks.get(f"login-acct-locked:{name}") is not None))

    def register_failure(self, ip, username, known_browser=False):
        with _MUTEX:
            if not known_browser and rules.address_can_be_blocked(ip):
                _bump(f"login-ip-fail:{ip}", f"login-ip-locked:{ip}", rules.MAX_FAILS_PER_IP)
            key = self._key(ip, username)
            _bump(key, key + ":locked", rules.MAX_FAILS)
            name = _clean_name(username)
            if name:
                _bump(f"login-acct-fail:{name}", f"login-acct-locked:{name}", rules.MAX_FAILS_PER_ACCOUNT)

    def clear(self, ip, username):
        name = _clean_name(username)
        fail_keys = [self._key(ip, username)]
        lock_keys = [self._key(ip, username) + ":locked"]
        if name:
            fail_keys.append(f"login-acct-fail:{name}")
            lock_keys.append(f"login-acct-locked:{name}")
        _fail_cache().delete_many(fail_keys)
        _lock_cache().delete_many(lock_keys)

    def password_change_locked(self, user_id):
        return _lock_cache().get(f"pw-change-locked:{user_id}") is not None

    def register_password_change_failure(self, user_id):
        fail_key = f"pw-change-fail:{user_id}"
        fails = _fail_cache()
        with _MUTEX:
            count = fails.get(fail_key, 0) + 1
            if count >= rules.MAX_FAILS:
                _lock_cache().set(f"pw-change-locked:{user_id}", 1, rules.LOCK_SECONDS)
                fails.delete(fail_key)
            else:
                fails.set(fail_key, count, rules.LOCK_SECONDS)

    def clear_password_change(self, user_id):
        _fail_cache().delete(f"pw-change-fail:{user_id}")
        _lock_cache().delete(f"pw-change-locked:{user_id}")


class DjangoSessionRevoker:
    def revoke(self, user_id):
        """Delete every active Django session of this user."""
        uid, doomed = str(user_id), []
        for s in Session.objects.filter(expire_date__gt=timezone.now()).iterator(chunk_size=500):
            try:
                if str(s.get_decoded().get("_auth_user_id")) == uid:
                    doomed.append(s.session_key)
            except Exception:
                continue
        if doomed:
            Session.objects.filter(session_key__in=doomed).delete()


class DjangoUnitOfWork:
    def atomic(self):
        from infrastructure.shared.db_locks import advisory_xact_lock
        return advisory_xact_lock(0x41434354)


class WebSessions:
    """Signs a browser in with Django's session framework (used by the presentation layer)."""
    BACKEND = "django.contrib.auth.backends.ModelBackend"

    def sign_in(self, request, user_id, password):
        """Bind the session hash to the same account snapshot whose password was verified."""
        from django.contrib.auth import login

        user = User.objects.filter(pk=user_id, is_active=True).first()
        if user is None or not check_hash(password, user.password):
            return False
        login(request, user, backend=self.BACKEND)
        return True

    def keep_after_password_change(self, request, password):
        """Keep this browser signed in only if its newly set password is still current."""
        from django.contrib.auth import logout, update_session_auth_hash

        try:
            request.user.refresh_from_db()
        except User.DoesNotExist:
            logout(request)
            return False
        if not request.user.is_active or not check_hash(password, request.user.password):
            logout(request)
            return False
        update_session_auth_hash(request, request.user)
        return True
