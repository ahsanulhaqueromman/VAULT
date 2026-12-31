"""Accounts - use cases: sign-in checks, lockout, first-run setup and every change to web users.

Signing a browser in or out (Django sessions) is done by the presentation layer with the WebSessions
adapter from config/container.py; these use cases decide whether it may happen.
"""
from domain.accounts import rules
from domain.accounts.entities import ADMIN
from domain.shared.errors import NotFound, PermissionDenied, TooManyAttempts, ValidationError


class AccountUseCases:
    def __init__(self, repo, passwords, throttle, sessions, uow, queries):
        self.repo, self.passwords, self.throttle = repo, passwords, throttle
        self.sessions, self.uow, self.queries = sessions, uow, queries

    # ---------- reads ----------
    def needs_setup(self):
        """True only before the first administrator exists."""
        return not self.repo.any_exists()

    def get(self, user_id):
        user = self.repo.get(user_id)
        if user is None:
            raise NotFound("User not found")
        return user

    def user_rows(self):
        return self.queries.user_rows()

    def signin_history(self, account="", result="", q="", limit=500, *, paging=None):
        if paging:
            return self.queries.signin_history(account, result, q, limit, paging=paging)
        return self.queries.signin_history(account, result, q, limit)

    def signin_summary(self):
        return self.queries.signin_summary()

    # ---------- passwords ----------
    def password_problem(self, password, username):
        """Error text for a weak password, or '' (12+ characters, not common, not all digits, not the name)."""
        return rules.basic_password_problem(password) or self.passwords.strength_problem(password, username)

    # ---------- sign-in ----------
    def is_locked(self, ip, username, known_browser=False):
        """known_browser: this browser signed in as this username before (rules.KNOWN_BROWSER_DAYS), so a
        block of its whole address does not apply; the per-username limits do."""
        return self.throttle.is_locked(ip, username, known_browser)

    def sign_in(self, ip, username, password, known_browser=False):
        """(user or None, outcome): "ok", "disabled", "wrong_password", "unknown_user" or "locked".
        Unknown names take as long as known ones (no username probing); failures count towards the lockout.
        The lockout check, the password check and the count run as one step per username and address
        (throttle.attempt), so guesses sent in parallel cannot all pass the check before any is counted."""
        with self.throttle.attempt(ip, username):
            if self.throttle.is_locked(ip, username, known_browser):
                return None, "locked"
            return self._check_password(ip, username, password, known_browser)

    def _check_password(self, ip, username, password, known_browser):
        user = self.repo.find(username)
        if not isinstance(password, str) or len(password) > rules.PASSWORD_MAX:
            self.passwords.verify(None, "x")
            ok = False
        else:
            ok = self.passwords.verify(user.id if user else None, password) and user is not None
        if ok and user.is_active:
            self.throttle.clear(ip, username)
            return user, "ok"
        self.throttle.register_failure(ip, username, known_browser)
        if ok:
            return user, "disabled"
        return user, "wrong_password" if user else "unknown_user"

    # ---------- users ----------
    def create_first_admin(self, username, password, confirm):
        """First-run setup. Returns (user, "") or (None, error text); (None, "") when setup is already done."""
        error = (rules.username_problem(username) or self.password_problem(password, username)
                 or ("Passwords do not match" if password != confirm else ""))
        if error:
            return None, error
        with self.uow.atomic():
            if self.repo.any_exists():
                return None, ""
            return self.repo.create(username, password, ADMIN), ""

    def create_user(self, username, password, role, is_active=True):
        """Add a web user after checking the name, password strength and role."""
        rules.require_role(role)
        if not isinstance(is_active, bool):
            raise ValidationError("Account active state must be true or false", field="active")
        if error := rules.username_problem(username):
            raise ValidationError(error, field="username")
        if error := self.password_problem(password, username):
            raise ValidationError(error, field="password")
        return self.repo.create(username, password, role, is_active=is_active) if not is_active else self.repo.create(
            username, password, role)

    def change_own_password(self, actor, current, new):
        """Change the signed-in user's password (the view keeps this session; the others are dropped)."""
        if not isinstance(current, str) or not isinstance(new, str):
            raise ValidationError("Enter the current and the new password")
        with self.throttle.attempt("pw-change", str(actor.id)):
            if self.throttle.password_change_locked(actor.id):
                raise TooManyAttempts("Too many incorrect current password attempts. Try again later.")
            if len(current) <= rules.PASSWORD_MAX and self.passwords.verify(actor.id, current):
                if current == new:
                    raise ValidationError("New password must be different from your current password", field="new")
                error = self.password_problem(new, actor.username)
                if error:
                    raise ValidationError(error, field="new")
                with self.uow.atomic():
                    locked_user = self.repo.lock(actor.id)
                    if locked_user is None:
                        raise NotFound("User not found")
                    if not locked_user.is_active:
                        raise PermissionDenied("Account is disabled")
                    # Recheck under the same row lock in case an administrator reset the password.
                    if self.passwords.verify(actor.id, current):
                        self.repo.save(locked_user, password=new)
                        self.throttle.clear_password_change(actor.id)
                        return
            self.throttle.register_password_change_failure(actor.id)
        # Commit the shared failure count before returning the validation error.
        raise ValidationError("Current password is incorrect", field="current")

    def update_user(self, user_id, actor, data):
        """Change role / active flag / password (see rules.check_update). Returns the updated user."""
        target = self.get(user_id)
        role, active = data.get("role", target.role), data.get("active", target.is_active)
        password = data.get("password")
        given = password not in (None, "")
        rules.check_update(target, actor, role, active, given, self.repo.first_user_id())
        if given and (error := self.password_problem(password, target.username)):
            raise ValidationError(error, field="password")
        with self.uow.atomic():
            current = self.repo.lock(user_id)
            rules.check_update(current, actor, role, active, given, self.repo.first_user_id())
            role_changed = current.role != role
            rules.keeps_an_admin(current, role, active, self.repo.other_active_admins(user_id))
            current.role, current.is_active = role, active
            self.repo.save(current, password=password if given else None)
        if not active or given or role_changed:
            self.sessions.revoke(user_id)
        return current

    def delete_user(self, user_id, actor):
        """Remove a web user. Returns the removed user (for the audit text)."""
        target = self.get(user_id)
        rules.check_delete(target, actor, self.repo.first_user_id())
        with self.uow.atomic():
            current = self.repo.lock(user_id)
            rules.check_delete(current, actor, self.repo.first_user_id())
            rules.keeps_an_admin(current, None, False, self.repo.other_active_admins(user_id))
            self.repo.delete(user_id)
        self.sessions.revoke(user_id)
        return target
