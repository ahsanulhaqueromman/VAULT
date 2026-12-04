"""How many rejected logins one backup job may cause per username. Pure rule, standard library only.

Many networks log in to every device with ONE AAA (TACACS+ / RADIUS) account. When the password saved in VAULT
is wrong, trying it on every device fails hundreds of times on that one account: the AAA server locks it, and
the engineers who use the same account are locked out too (Cisco "login block-for" also blocks the device).

So, per job and per username:
  * until the username has logged in successfully once, only ONE login with it runs at a time;
  * after `limit` rejected logins and no success, it is not used again in this job: the remaining devices fail
    at once with LoginBlocked, without a login attempt;
  * once it has logged in somewhere the account itself is fine: later rejections are about one device (a local
    account with another password) and do not block the other devices.
"""
import threading
from contextlib import contextmanager


class LoginBlocked(Exception):
    """This username was rejected too often in this job; no login was attempted."""


def blocked_message(username, rejected):
    return (f"Login not attempted: the user '{username}' was rejected {rejected} times in this backup job and did not "
            "log in anywhere, so VAULT stopped using it to avoid locking the account on the AAA / RADIUS server. "
            "Check the saved username and password, then back up again. Nothing was saved.")


class LoginGuard:
    def __init__(self, limit=3):
        self.limit = max(1, int(limit))
        self._cond = threading.Condition()
        self._users = {}             # username (lower case) -> {"ok", "rejected", "busy"}

    @staticmethod
    def _key(username):
        return str(username or "").strip().lower()

    def _is_blocked(self, state):
        return not state["ok"] and state["rejected"] >= self.limit

    def blocked(self, username):
        """True when this username is no longer used in this job."""
        with self._cond:
            state = self._users.get(self._key(username))
            return bool(state) and self._is_blocked(state)

    @contextmanager
    def login(self, username, is_rejection):
        """Wrap ONE login. `is_rejection(exc)` says whether an exception means "username or password rejected".
        Raises LoginBlocked (before any login) when the username is blocked."""
        key, gated = self._key(username), False
        with self._cond:
            while True:
                state = self._users.setdefault(key, {"ok": False, "rejected": 0, "busy": False})
                if state["ok"]:
                    break
                if self._is_blocked(state):
                    raise LoginBlocked(blocked_message(username, state["rejected"]))
                if not state["busy"]:
                    state["busy"] = gated = True
                    break
                self._cond.wait(1.0)
        try:
            yield
        except BaseException as exc:
            if is_rejection(exc):
                with self._cond:
                    state["rejected"] += 1
            raise
        else:
            with self._cond:
                state["ok"] = True
        finally:
            if gated:
                with self._cond:
                    state["busy"] = False
                    self._cond.notify_all()
