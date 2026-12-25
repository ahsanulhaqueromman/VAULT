"""Accounts use cases against in-memory fakes."""
import contextlib
import threading
import time
import unittest

from application.accounts.use_cases import AccountUseCases
from domain.accounts import rules
from domain.accounts.entities import UserAccount
from domain.shared.actor import Actor
from domain.shared.errors import Conflict, PermissionDenied, TooManyAttempts, ValidationError


class Repo:
    def __init__(self):
        self.users, self.passwords = {}, {}

    def get(self, i):
        u = self.users.get(i)
        return UserAccount(**vars(u)) if u else None

    def find(self, name):
        return next((self.get(i) for i, u in self.users.items() if u.username.lower() == name.lower()), None)

    def any_exists(self):
        return bool(self.users)

    def first_user_id(self):
        return min(self.users) if self.users else None

    def create(self, username, password, role, is_active=True):
        if self.find(username):
            raise Conflict("That username already exists")
        i = len(self.users) + 1
        self.users[i], self.passwords[i] = UserAccount(i, username, role, is_active=is_active), password
        return self.get(i)

    def lock(self, i):
        return self.get(i)

    def save(self, user, password=None):
        self.users[user.id] = UserAccount(**vars(user))
        if password:
            self.passwords[user.id] = password

    def delete(self, i):
        del self.users[i]

    def other_active_admins(self, i):
        return sum(1 for k, u in self.users.items() if k != i and u.is_active_admin)


class Passwords:
    def __init__(self, repo):
        self.repo = repo

    def verify(self, user_id, password):
        return user_id is not None and self.repo.passwords.get(user_id) == password

    def strength_problem(self, password, username):
        return "This password is too short." if len(password) < 12 else ""


class Throttle:
    def __init__(self):
        self.fails, self.pw_fails = [], 0
        self.lock = threading.Lock()

    def attempt(self, ip, username):
        return self.lock                        # the real adapter: one lock per username / address

    def is_locked(self, ip, username, known_browser=False):
        return len(self.fails) >= 5

    def register_failure(self, ip, username, known_browser=False):
        self.fails.append((ip, username, known_browser))

    def clear(self, ip, username):
        self.fails.clear()

    def password_change_locked(self, user_id):
        return self.pw_fails >= 5

    def register_password_change_failure(self, user_id):
        self.pw_fails += 1

    def clear_password_change(self, user_id):
        self.pw_fails = 0


class Sessions:
    def __init__(self):
        self.revoked = []

    def revoke(self, user_id):
        self.revoked.append(user_id)


class Uow:
    def atomic(self):
        return contextlib.nullcontext()


PW = "correct horse battery"


class AccountTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.throttle, self.sessions = Repo(), Throttle(), Sessions()
        self.uc = AccountUseCases(self.repo, Passwords(self.repo), self.throttle, self.sessions, Uow(), None)
        self.first, _ = self.uc.create_first_admin("admin", PW, PW)
        self.root = Actor(self.first.id, "admin", is_admin=True)

    def test_first_admin_only_once(self):
        self.assertEqual(self.uc.create_first_admin("second", PW, PW), (None, ""))
        self.assertFalse(self.uc.needs_setup())

    def test_setup_validates(self):
        repo = Repo()
        uc = AccountUseCases(repo, Passwords(repo), Throttle(), Sessions(), Uow(), None)
        self.assertIn("match", uc.create_first_admin("admin", PW, PW + "x")[1])
        self.assertIn("Username", uc.create_first_admin("a", PW, PW)[1])

    def test_sign_in_outcomes(self):
        self.assertEqual(self.uc.sign_in("1.1.1.1", "ADMIN", PW)[1], "ok")
        self.assertEqual(self.uc.sign_in("1.1.1.1", "admin", "nope")[1], "wrong_password")
        self.assertEqual(self.uc.sign_in("1.1.1.1", "ghost", PW)[1], "unknown_user")
        self.assertEqual(self.uc.sign_in("1.1.1.1", "admin", "x" * 200)[1], "wrong_password")
        self.assertEqual(len(self.throttle.fails), 3)

    def test_a_locked_account_is_not_checked(self):
        for _ in range(5):
            self.uc.sign_in("1.1.1.1", "admin", "nope")
        checked = []
        self.uc.passwords.verify = lambda *a: checked.append(a) or True
        self.assertEqual(self.uc.sign_in("1.1.1.1", "admin", PW), (None, "locked"))
        self.assertEqual(checked, [])           # no password test at all while locked

    def test_parallel_guesses_cannot_pass_the_lockout_together(self):
        """10 wrong passwords sent at once: before, all 10 passed the lock check before any was counted."""
        slow = self.uc.passwords.verify

        def verify(*args):
            time.sleep(0.02)                    # a real password hash takes time: the window for the race
            return slow(*args)
        self.uc.passwords.verify = verify
        outcomes, gate = [], threading.Barrier(10)

        def guess():
            gate.wait(timeout=5)
            outcomes.append(self.uc.sign_in("1.1.1.1", "admin", "nope")[1])
        threads = [threading.Thread(target=guess) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(outcomes), ["locked"] * 5 + ["wrong_password"] * 5)
        self.assertEqual(len(self.throttle.fails), 5)

    def test_a_known_browser_is_passed_to_the_lockout(self):
        self.uc.sign_in("1.1.1.1", "admin", "nope", known_browser=True)
        self.assertEqual(self.throttle.fails[-1], ("1.1.1.1", "admin", True))

    def test_disabled_user_cannot_sign_in(self):
        op = self.uc.create_user("oper", PW, "operator")
        self.uc.update_user(op.id, self.root, {"active": False})
        self.assertEqual(self.uc.sign_in("1.1.1.1", "oper", PW)[1], "disabled")
        self.assertIn(op.id, self.sessions.revoked)

    def test_create_user_rules(self):
        with self.assertRaises(ValidationError):
            self.uc.create_user("oper", PW, "root")
        with self.assertRaises(ValidationError):
            self.uc.create_user("oper", "short", "viewer")
        with self.assertRaises(Conflict):
            self.uc.create_user("ADMIN", PW, "viewer")
        disabled = self.uc.create_user("inactive_op", PW, "operator", is_active=False)
        self.assertFalse(disabled.is_active)

    def test_last_admin_and_first_account_are_protected(self):
        second = self.uc.create_user("admin2", PW, "admin")
        me = Actor(second.id, "admin2", is_admin=True)
        with self.assertRaises(ValidationError):                 # first account cannot be demoted
            self.uc.update_user(self.first.id, me, {"role": "viewer"})
        with self.assertRaises(ValidationError):                 # nor deleted
            self.uc.delete_user(self.first.id, me)
        with self.assertRaises(ValidationError):                 # nor can you demote yourself
            self.uc.update_user(second.id, me, {"role": "viewer"})
        with self.assertRaises(PermissionDenied):                # first account password: superuser only
            self.uc.update_user(self.first.id, me, {"password": PW + "!"})
        self.uc.delete_user(second.id, self.root)
        self.assertIsNone(self.repo.get(second.id))

    def test_change_own_password(self):
        with self.assertRaises(ValidationError):
            self.uc.change_own_password(self.root, PW, PW)
        for _ in range(5):
            with self.assertRaises(ValidationError):
                self.uc.change_own_password(self.root, "wrong", PW + "2")
        with self.assertRaises(TooManyAttempts):
            self.uc.change_own_password(self.root, PW, PW + "2")
        self.throttle.pw_fails = 0
        self.uc.change_own_password(self.root, PW, PW + "2")
        self.assertEqual(self.repo.passwords[self.first.id], PW + "2")

    def test_change_own_password_uses_locked_current_state(self):
        op = self.uc.create_user("oper", PW, "operator")
        actor = Actor(op.id, "oper", is_admin=False)
        self.repo.users[op.id].role = "viewer"
        self.uc.change_own_password(actor, PW, PW + "2")
        saved = self.repo.get(op.id)
        self.assertEqual(saved.role, "viewer")
        self.assertTrue(saved.is_active)

    def test_in_flight_password_change_cannot_overwrite_admin_reset(self):
        op = self.uc.create_user("oper", PW, "operator")
        actor = Actor(op.id, "oper", is_admin=False)
        original_lock = self.repo.lock

        def lock_after_reset(user_id):
            self.repo.passwords[user_id] = "administrator reset password"
            return original_lock(user_id)

        self.repo.lock = lock_after_reset
        with self.assertRaisesRegex(ValidationError, "Current password is incorrect"):
            self.uc.change_own_password(actor, PW, PW + "2")
        self.assertEqual(self.repo.passwords[op.id], "administrator reset password")

    def test_disabled_account_cannot_change_its_password(self):
        op = self.uc.create_user("oper", PW, "operator")
        actor = Actor(op.id, "oper", is_admin=False)
        self.repo.users[op.id].is_active = False

        with self.assertRaises(PermissionDenied):
            self.uc.change_own_password(actor, PW, PW + "2")
        self.assertEqual(self.repo.passwords[op.id], PW)

    def test_standard_session_idle_limit_is_independent_of_remembered_lifetime(self):
        self.assertFalse(rules.idle_expired(100, 999, False, 900))
        self.assertTrue(rules.idle_expired(100, 1000, False, 900))
        self.assertFalse(rules.idle_expired(100, 1000, True, 900))

    def test_only_viewers_can_use_persistent_sign_in(self):
        self.assertTrue(rules.remembered_session_allowed("viewer"))
        for role in ("admin", "operator", "unknown"):
            self.assertFalse(rules.remembered_session_allowed(role))

    def test_keep_signed_in_session_lifetime_rules(self):
        # Standard sign-in: browser-session cookie (0), 24-hour absolute server limit
        self.assertEqual(rules.session_expiry_seconds(False), 0)
        self.assertEqual(rules.session_absolute_max_seconds(False), 24 * 60 * 60)
        self.assertFalse(rules.session_expired(1000, 1000 + 23 * 3600, remember=False))
        self.assertTrue(rules.session_expired(1000, 1000 + 25 * 3600, remember=False))

        # Keep me signed in: 7-day persistent cookie (604800 s), survives past 24h and up to 7 days
        seven_days = 7 * 86400
        self.assertEqual(rules.session_expiry_seconds(True), seven_days)
        self.assertEqual(rules.session_absolute_max_seconds(True), seven_days)
        self.assertFalse(rules.session_expired(1000, 1000 + 25 * 3600, remember=True))
        self.assertFalse(rules.session_expired(1000, 1000 + 6 * 86400, remember=True))
        self.assertTrue(rules.session_expired(1000, 1000 + seven_days + 1, remember=True))

    def test_role_change_revokes_existing_sessions(self):
        op = self.uc.create_user("oper", PW, "operator")
        self.sessions.revoked.clear()
        self.uc.update_user(op.id, self.root, {"role": "operator"})
        self.assertEqual(self.sessions.revoked, [])
        self.uc.update_user(op.id, self.root, {"role": "viewer"})
        self.assertEqual(self.sessions.revoked, [op.id])


if __name__ == "__main__":
    unittest.main()
