"""Accounts - adapters for the ports in domain/accounts/ports.py (Django auth, sessions, transactions)."""
from django.contrib.auth.hashers import check_password as check_hash
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError
from django.utils import timezone

from domain.accounts.entities import ADMIN, UserAccount
from domain.shared.errors import Conflict, NotFound
from infrastructure.accounts.models import User

_DUMMY_HASH = make_password("not-a-real-password")      # keeps timing equal for unknown usernames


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
