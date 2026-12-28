"""Serialize authentication decisions across workers using the portal PostgreSQL database."""
from contextlib import contextmanager
from datetime import timedelta
from hashlib import sha256

from django.db import connection, transaction
from django.db.models.functions import Now

from domain.accounts import rules
from infrastructure.accounts.models import ThrottleWindow


def _key(scope, value):
    # Bounded keys keep raw login form data out of the counters table.
    return sha256(f"vault:{scope}:{value}".encode()).hexdigest()


def _login_keys(ip, username, known_browser):
    name = username.strip().lower()
    keys = {_key("pair", f"{ip}/{name}"): rules.MAX_FAILS}
    if name:
        keys[_key("account", name)] = rules.MAX_FAILS_PER_ACCOUNT
    if not known_browser and rules.address_can_be_blocked(ip):
        keys[_key("address", ip)] = rules.MAX_FAILS_PER_IP
    return keys


def _active(keys):
    return ThrottleWindow.objects.filter(pk__in=keys, expires_at__gt=Now())


def _record_failure(limits, *, sliding=False):
    # attempt() holds the relevant locks, including for keys with no row yet.
    active = _active(limits).in_bulk()
    rows = []
    for key, threshold in limits.items():
        previous = active.get(key)
        count = previous.failures + 1 if previous else 1
        locked = count >= threshold
        # Sign-in failures share a fixed window. A new lock always lasts the full interval.
        expires = previous.expires_at if previous and not locked and not sliding else (
            Now() + timedelta(seconds=rules.LOCK_SECONDS)
        )
        rows.append(ThrottleWindow(key=key, failures=count, locked=locked, expires_at=expires))
    ThrottleWindow.objects.bulk_create(rows, update_conflicts=True, unique_fields=["key"],
                                       update_fields=["failures", "locked", "expires_at"])


def clear_expired_windows():
    ThrottleWindow.objects.filter(expires_at__lte=Now()).delete()


class DatabaseLoginThrottle:
    @contextmanager
    def attempt(self, ip, username):
        if ip == "pw-change":
            keys = [_key("password", username)]
        else:
            keys = _login_keys(ip, username, known_browser=False)
        # The same order in every worker prevents cycles for overlapping address/account keys.
        # Transaction locks also cover first attempts before a counter exists.
        with transaction.atomic():
            with connection.cursor() as cursor:
                for key in sorted(keys):
                    cursor.execute("SELECT pg_advisory_xact_lock(%s)", [int(key[:15], 16)])
            yield

    def is_locked(self, ip, username, known_browser=False):
        return _active(_login_keys(ip, username, known_browser)).filter(locked=True).exists()

    def register_failure(self, ip, username, known_browser=False):
        _record_failure(_login_keys(ip, username, known_browser))

    def clear(self, ip, username):
        # Success clears the pair and account windows, never the whole office's address limit.
        ThrottleWindow.objects.filter(pk__in=_login_keys(ip, username, known_browser=True)).delete()

    def password_change_locked(self, user_id):
        return _active([_key("password", user_id)]).filter(locked=True).exists()

    def register_password_change_failure(self, user_id):
        _record_failure({_key("password", user_id): rules.MAX_FAILS}, sliding=True)

    def clear_password_change(self, user_id):
        ThrottleWindow.objects.filter(pk=_key("password", user_id)).delete()
