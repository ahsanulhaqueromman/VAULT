"""Break-glass logins: the matching rule and the check, with in-memory ports (no database, no RADIUS)."""
import unittest
from datetime import timedelta

from application.commandlog.use_cases import SessionLogUseCases
from domain.commandlog import break_glass
from tests.unit.commandlog.test_session_log import NOW, MemoryRadius, MemoryStore


def login(id_, minutes_ago, user="alice", ip="10.0.0.1", source="192.0.2.7"):
    return {"id": id_, "username": user, "device_ip": ip, "at": NOW - timedelta(minutes=minutes_ago),
            "source_ip": source}


def accept(minutes_ago, user="alice", ip="10.0.0.1"):
    return (user, ip, NOW - timedelta(minutes=minutes_ago), "192.0.2.7")


class Store(MemoryStore):
    def __init__(self, logins=(), on=True):
        super().__init__()
        self.logins, self.on, self.recorded, self.asked = list(logins), on, [], None

    def break_glass_on(self):
        return self.on

    def recent_logins(self, since, until):
        self.asked = (since, until)
        done = {r["id"] for r in self.recorded}
        return [l for l in self.logins if since <= l["at"] < until and l["id"] not in done]

    def record_break_glass(self, rows):
        self.recorded.extend(rows)
        return len(rows)

    def open_break_glass(self, limit, *, only_users=(), exclude_users=()):
        if not self.on:
            return [], 0
        rows = [{k: r[k] for k in ("id", "device_ip", "username", "source_ip", "at")} for r in self.recorded]
        rows = [r for r in rows if (not only_users or r["username"] in only_users)
                and r["username"] not in exclude_users]
        return rows[:limit], len(rows)

    def acknowledge_break_glass(self, row_id, username):
        return {"device_ip": "10.0.0.1", "username": "alice"} if row_id == 1 else None


class Radius(MemoryRadius):
    def __init__(self, uses=("10.0.0.1", "10.0.0.2"), **kw):
        super().__init__(**kw)
        self.uses = set(uses)

    def radius_devices(self, since):
        self._check()
        return self.uses


def make(store, radius):
    return SessionLogUseCases(store, radius, clock=lambda: NOW)


class RuleTests(unittest.TestCase):
    def test_unmatched(self):
        logins = [login(1, 10), login(2, 10, user="ALICE"), login(3, 10, user="bob"), login(4, 10, ip="10.0.0.2"),
                  login(5, 30)]
        accepts = [("alice", "10.0.0.1", NOW - timedelta(minutes=11))]
        self.assertEqual([l["id"] for l in break_glass.unmatched(logins, accepts)], [3, 4, 5])
        # the Accept is within 5 minutes either side (clocks differ a little)
        self.assertEqual(break_glass.unmatched([login(1, 10)], [("alice", "10.0.0.1", NOW - timedelta(minutes=6))]),
                         [])

    def test_notice(self):
        self.assertIsNone(break_glass.notice([]))
        n = break_glass.notice([{"device_ip": "10.0.0.1", "name": "core-sw", "username": "admin"},
                                {"device_ip": "10.0.0.9", "name": "", "username": "admin"}])
        self.assertEqual((n["severity"], n["title"], n["detail"], n["count"]),
                         ("critical", "Login without RADIUS on 2 devices", "10.0.0.9, core-sw; account: admin", 2))


class UseCaseTests(unittest.TestCase):
    def test_local_logins_on_radius_devices_are_recorded_once(self):
        store = Store([login(1, 10), login(2, 20, user="admin"), login(3, 15, ip="10.0.0.9"), login(4, 1)])
        uc = make(store, Radius(logins=[accept(10)]))
        self.assertEqual(uc.check_break_glass(), 1)                 # 2: admin had no Accept
        self.assertEqual([r["id"] for r in store.recorded], [2])     # 3: not a RADIUS device; 4: too new to check
        self.assertEqual(store.asked, (NOW - break_glass.LOOK_BACK, NOW - break_glass.SETTLE))
        self.assertEqual(uc.check_break_glass(), 0)                  # already recorded
        data = uc.break_glass()
        self.assertEqual((data["count"], data["rows"][0]["name"], data["rows"][0]["username"]), (1, "core-sw", "admin"))
        self.assertEqual(uc.break_glass_notice()["title"], "Login without RADIUS on 1 device")

    def test_radius_down_or_switch_off_records_nothing(self):
        store = Store([login(2, 20, user="admin")])
        self.assertEqual(make(store, Radius(down=True)).check_break_glass(), 0)
        off = Store([login(2, 20, user="admin")], on=False)
        self.assertEqual((make(off, Radius()).check_break_glass(), off.asked), (0, None))
        self.assertIsNone(make(off, Radius()).break_glass_notice())

    def test_acknowledge(self):
        uc = make(Store(), Radius())
        self.assertEqual(uc.acknowledge_break_glass(1, "boss")["username"], "alice")
        self.assertIsNone(uc.acknowledge_break_glass(9, "boss"))


if __name__ == "__main__":
    unittest.main()
