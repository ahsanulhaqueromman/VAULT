"""RADIUS: the form rules and the use cases, with an in-memory FreeRADIUS database (no PostgreSQL, no restart)."""
import sys
import unittest
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from application.radius.use_cases import RadiusUseCases
from domain.radius import rules
from domain.radius.entities import NasClient
from domain.shared.errors import Conflict, NotFound, ValidationError

GOOD = {"username": "alice", "password": "longenough", "level": "read-only"}


class Directory:
    def __init__(self):
        self.users = {"bob": {"username": "bob", "level": "read-write"}}
        self.nas = {7: NasClient(id=7, nasname="10.0.0.1", shortname="sw1", type="huawei", secret="s3cret-value-x")}

    def list_users(self, query=""):
        return [u for u in self.users.values() if query in u["username"]]

    def user_exists(self, username):
        return any(k.lower() == username.lower() for k in self.users)

    def canonical_username(self, username):
        if username in self.users:
            return username
        for k in self.users:
            if k.lower() == username.lower():
                return k
        return None

    def access_of(self, username):
        return self.users[username]

    def selectable_devices(self):
        return [{"name": "sw1", "ip": "10.0.0.1", "single": True, "role": "Core switch"},
                {"name": "lan", "ip": "10.1.0.0/24", "single": False, "role": "Other"}]

    def distinct_roles(self):
        return rules.role_choices(["core switch", "Lab"])

    def limit_diagnostic(self, hours=24):
        return "checked", []

    def deactivation_diagnostic(self, hours=24):
        return "checked", [{"username": "bob", "count": 1, "last": "05 Dec 2026, 10:00 PM"}]

    def nas_rows(self):
        return [{"id": d.id, "nasname": d.nasname} for d in self.nas.values()]

    def get_nas(self, pk):
        if pk not in self.nas:
            raise NotFound("NAS client not found")
        return self.nas[pk]

    def recent_logins(self, q="", limit=20000, since=None, until=None, result=""):
        self.asked = result
        return [{"username": "bob", "authdate": datetime(2026, 11, 30, 10, 0), "from": ""}], True

    def paged_logins(self, q="", since=None, until=None, result="", page=1, size=10, anchor=None):
        self.page_args = (page, size, anchor)
        rows, on = self.recent_logins(q=q, since=since, until=until, result=result)
        return rows, on, {"page": page, "size": size, "pages": 3, "total": 25, "anchor": "90"}

    def login_summary(self, hours=24, since=None, until=None):
        return {"hours": hours}


class Admin:
    def __init__(self, directory):
        self.d, self.lines, self.calls = directory, [], []

    def audit(self, actor, action, target="", detail="", ip=None):
        self.lines.append((action, target, detail))

    def create_user(self, username, password, level, devices=(), types=(), *, allow_all=False):
        self.allow_all = allow_all
        self.d.users[username] = {"username": username, "level": level}

    def update_user(self, username, level=None, password=None, devices=None, types=None, *, allow_all=False):
        self.allow_all = allow_all
        self.calls.append(("update", username, level, password, devices, types))

    def set_user_active(self, username, active):
        self.calls.append(("active", username, active))

    def delete_user(self, username):
        del self.d.users[username]

    def add_nas_devices(self, addresses_text, names_text, vendor, secret="", description="", role=""):
        entries = rules.nas_batch(addresses_text, names_text, vendor, secret, description)
        known = {x.nasname for x in self.d.nas.values()}
        added = [{"id": 10 + i, "name": n, "nasname": a} for i, (a, n) in enumerate(e for e in entries
                                                                                    if e[0] not in known)]
        skipped = [{"nasname": a, "name": n, "reason": "already in NAS (left unchanged)"} for a, n in entries
                   if a in known]
        return {"added": added, "skipped": skipped, "secret": secret, "reloaded": True, "restarted": False}

    def update_nas_type(self, device, vendor):
        self.calls.append(("type", device.id, vendor))

    def update_nas_role(self, device, role):
        return rules.checked_role(role, self.d.distinct_roles())

    def delete_nas(self, device):
        del self.d.nas[device.id]
        return True

    def reload_permission_ok(self):
        return True


class SessionLog:
    def fill_login_sources(self, logins):
        for row in logins:
            row["from"] = row["from"] or "192.0.2.7"


def make():
    d = Directory()
    return RadiusUseCases(d, Admin(d), SessionLog())


class RuleTests(unittest.TestCase):
    def test_username_and_password(self):
        self.assertEqual(rules.username("a.b_c@d-1"), "a.b_c@d-1")
        for bad in ("", "...", "has space", "x" * 65):
            with self.assertRaises(ValidationError):
                rules.username(bad)
        self.assertEqual(rules.password({}, required=False), "")
        with self.assertRaises(ValidationError):
            rules.password({"password": "short"}, required=True)

    def test_devices_and_groups(self):
        self.assertEqual(rules.devices({"devices": ["10.0.0.9", "10.0.0.10", "10.0.0.9"]},
                                       {"10.0.0.9", "10.0.0.10"}), ["10.0.0.9", "10.0.0.10"])
        with self.assertRaises(ValidationError):
            rules.devices({"devices": ["10.9.9.9"]}, {"10.0.0.1"})
        self.assertEqual(rules.device_groups({"types": ["Core", " core ", "", "Lab"]}), ["Core", "Lab"])
        self.assertEqual(rules.scope([], []), "no devices")
        self.assertEqual(rules.scope(["10.0.0.1"], ["Core"]), "only type Core, 10.0.0.1")

    def test_roles(self):
        self.assertEqual(rules.checked_role("core SWITCH", ["Core switch"]), "Core switch")
        self.assertEqual(rules.checked_role("", []), "Other")
        self.assertEqual(rules.checked_role("lab", []), "Lab")
        self.assertEqual(rules.role_choices(["Lab", "lab", "core router"])[-1], "Lab")
        self.assertEqual(rules.role_choices(["core router"]), rules.ROLE_SUGGESTIONS)

    def test_nas_batch(self):
        self.assertEqual(rules.nas_batch("10.0.0.1, 10.0.0.2", "", "cisco"),
                         [("10.0.0.1", "10.0.0.1"), ("10.0.0.2", "10.0.0.2")])
        self.assertEqual(rules.nas_batch("10.0.0.1;10.1.0.0/24", "a\nb", "huawei"),
                         [("10.0.0.1", "a"), ("10.1.0.0/24", "b")])
        for args in (("", "", "cisco"), ("10.0.0.1", "a,b", "cisco"), ("nope", "", "cisco"),
                     ("10.0.0.1", "", "acme"), ("10.0.0.1", "", "cisco", "short")):
            with self.assertRaises(ValidationError):
                rules.nas_batch(*args)


    def test_nas_batch_refuses_wide_or_special_networks(self):
        # every NAS entry is opened in the firewall: a typo must not open RADIUS / syslog to the internet
        for addr in ("10.0.0.1/1", "0.0.0.0/1", "0.0.0.0/0", "2001:db8::/16", "127.0.0.1", "224.0.0.5",
                     "169.254.1.1", "0.0.0.0", "240.0.0.1"):
            with self.subTest(addr=addr), self.assertRaises(ValidationError):
                rules.nas_batch(addr, "", "cisco")
        self.assertEqual(len(rules.nas_batch("10.0.0.0/8, 2001:db8::/32, 192.0.2.7", "", "cisco")), 3)

    def test_nas_batch_normalizes_addresses_and_supports_ipv6_single_ips(self):
        self.assertEqual(
            rules.nas_batch("10.0.0.1/32, 10.0.0.5/24, 2001:0db8::1/128", "", "cisco"),
            [("10.0.0.1", "10.0.0.1"), ("10.0.0.0/24", "10.0.0.0/24"), ("2001:db8::1", "2001:db8::1")],
        )
        self.assertTrue(rules.is_single_ip("2001:db8::1"))
        self.assertEqual(
            rules.devices({"devices": ["2001:db8::2", "10.0.0.1"]}, {"10.0.0.1", "2001:db8::2"}),
            ["10.0.0.1", "2001:db8::2"],
        )

    def test_non_string_level_or_vendor_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            rules.level({"level": []})
        with self.assertRaises(ValidationError):
            rules.vendor({})

class UserTests(unittest.TestCase):
    def test_create_audits_the_scope(self):
        uc = make()
        out = uc.create_user("admin", "203.0.113.1", {**GOOD, "devices": ["10.0.0.1"], "types": ["Lab"]})
        self.assertEqual(out, {"username": "alice", "level": "read-only", "devices": ["10.0.0.1"],
                               "types": ["Lab"], "access_mode": "restricted"})
        self.assertEqual(uc.admin.lines, [("user.create", "alice", "read-only; only type Lab, 10.0.0.1")])

    def test_create_refuses_a_network_entry_and_a_taken_name(self):
        uc = make()
        with self.assertRaises(ValidationError):
            uc.create_user("admin", None, {**GOOD, "devices": ["10.1.0.0/24"]})
        with self.assertRaises(Conflict):
            uc.create_user("admin", None, {**GOOD, "username": "bob"})
        self.assertEqual(uc.admin.lines, [])

    def test_create_refuses_case_insensitive_duplicate(self):
        uc = make()
        for taken in ("BOB", "Bob"):
            with self.subTest(taken=taken), self.assertRaises(Conflict):
                uc.create_user("admin", None, {**GOOD, "username": taken})
        self.assertEqual(uc.admin.lines, [])

    def test_update_active_and_delete_resolve_canonical_username(self):
        uc = make()
        uc.update_user("admin", None, "BOB", {"level": "super-admin"})
        uc.set_active("admin", None, "Bob", {"active": False})
        uc.delete_user("admin", None, "bOb")
        self.assertEqual(uc.admin.calls, [("update", "bob", "super-admin", None, None, None),
                                          ("active", "bob", False)])
        self.assertEqual(uc.admin.lines, [("user.update", "bob", "super-admin"),
                                          ("user.disable", "bob", ""),
                                          ("user.delete", "bob", "")])
        self.assertNotIn("bob", uc.directory.users)

    def test_partial_update_retains_other_grants(self):
        uc = make()
        uc.directory.users["bob"]["types"] = ["Core"]
        uc.update_user("admin", None, "bob", {"level": "read-only", "devices": []})
        self.assertEqual(uc.admin.calls[-1][-2:], ([], ["Core"]))
        self.assertFalse(uc.admin.allow_all)

    def test_empty_access_cannot_silently_grant_all(self):
        uc = make()
        for payload in ({"devices": [], "types": []}, {"access_mode": "restricted"},
                        {"access_mode": "all", "types": ["Core"]}):
            with self.assertRaises(ValidationError):
                uc.update_user("admin", None, "bob", {"level": "read-only", **payload})
        self.assertFalse(uc.admin.calls)
        uc.update_user("admin", None, "bob", {"level": "read-only", "access_mode": "none"})
        self.assertFalse(uc.admin.allow_all)
        self.assertIn("no devices", uc.admin.lines[-1][2])
        uc.create_user("admin", None, {**GOOD, "access_mode": "all"})
        self.assertTrue(uc.admin.allow_all)

    def test_update_keeps_access_when_not_sent(self):
        uc = make()
        uc.update_user("admin", None, "bob", {"level": "super-admin"})
        uc.update_user("admin", None, "bob", {"level": "read-only", "password": "newpassword", "devices": [], "types": [], "access_mode": "all"})
        self.assertEqual(uc.admin.calls, [("update", "bob", "super-admin", None, None, None),
                                          ("update", "bob", "read-only", "newpassword", [], [])])
        self.assertEqual([x[2] for x in uc.admin.lines], ["super-admin", "read-only; all devices +password"])

    def test_missing_user(self):
        uc = make()
        with self.assertRaises(NotFound):
            uc.update_user("admin", None, "ghost", {"level": "read-only"})
        with self.assertRaises(NotFound):
            uc.delete_user("admin", None, "ghost")
        uc.delete_user("admin", None, "bob")
        self.assertEqual(uc.admin.lines, [("user.delete", "bob", "")])

    def test_deactivate_and_activate_are_audited(self):
        uc = make()
        self.assertEqual(uc.set_active("admin", "203.0.113.1", "bob", {"active": False}),
                         {"username": "bob", "active": False})
        uc.set_active("admin", "203.0.113.1", "bob", {"active": True})
        self.assertEqual(uc.admin.calls, [("active", "bob", False), ("active", "bob", True)])
        self.assertEqual(uc.admin.lines, [("user.disable", "bob", ""), ("user.enable", "bob", "")])

    def test_deactivate_needs_a_true_or_false_and_an_existing_user(self):
        uc = make()
        for bad in ({}, {"active": "false"}, {"active": 0}, {"active": None}):
            with self.assertRaises(ValidationError):
                uc.set_active("admin", None, "bob", bad)
        with self.assertRaises(NotFound):
            uc.set_active("admin", None, "ghost", {"active": False})
        self.assertEqual((uc.admin.calls, uc.admin.lines), ([], []))

    def test_diagnostic_failure_keeps_other_warnings_and_directory(self):
        uc = make()
        uc.directory.limit_diagnostic = lambda: ("unsupported", [])
        uc.directory.deactivation_diagnostic = lambda: ("checked", [{"username": "bob"}])
        page = uc.users_page()
        self.assertEqual(page["diagnostics"], {"limit_violations": "unsupported", "disabled_accepted": "checked"})
        self.assertEqual(page["disabled_accepted"], [{"username": "bob"}])
        self.assertTrue(page["users"])
        uc.directory.limit_diagnostic = lambda: ("checked", [])
        uc.directory.deactivation_diagnostic = lambda: ("unavailable", [])
        self.assertEqual(uc.users_page()["diagnostics"]["disabled_accepted"], "unavailable")

    def test_users_page_warns_when_a_deactivated_user_still_got_in(self):
        self.assertEqual(make().users_page()["disabled_accepted"][0]["username"], "bob")

    def test_users_page(self):
        page = make().users_page("  bo ")
        self.assertEqual([u["username"] for u in page["users"]], ["bob"])
        self.assertEqual(page["levels"], rules.LEVELS)


class NasTests(unittest.TestCase):
    def test_page_has_no_secrets(self):
        page = make().nas_page()
        self.assertNotIn("secret", page["devices"][0])
        self.assertEqual(page["vendors"][0], {"key": "cisco", "label": "Cisco"})
        self.assertTrue(page["reload_ok"])

    def test_add_audits_each_device_and_skips_existing(self):
        uc = make()
        out = uc.add_nas("admin", None, {"nasname": "10.0.0.1, 10.0.0.2, 10.0.0.3", "vendor": "cisco"})
        self.assertEqual((out["id"], len(out["skipped"])), (10, 1))
        self.assertEqual([x[:2] for x in uc.admin.lines], [("nas.create", "10.0.0.2"), ("nas.create", "10.0.0.3")])

    def test_add_nothing_new_is_a_conflict(self):
        with self.assertRaisesRegex(Conflict, "Nothing was added. 10.0.0.1: already in NAS"):
            make().add_nas("admin", None, {"nasname": "10.0.0.1", "vendor": "cisco"})

    def test_change(self):
        uc = make()
        uc.change_nas("admin", None, 7, {"vendor": "huawei-3", "role": "core switch"})
        self.assertEqual(uc.admin.lines, [("nas.update", "10.0.0.1", "type huawei -> huawei-3; role -> Core switch")])
        with self.assertRaises(ValidationError):
            uc.change_nas("admin", None, 7, {})
        with self.assertRaises(ValidationError):
            uc.change_nas("admin", None, 7, {"vendor": "acme"})
        with self.assertRaises(NotFound):
            uc.change_nas("admin", None, 99, {"vendor": "cisco"})

    def test_secret_and_delete_are_audited(self):
        uc = make()
        self.assertEqual(uc.nas_secret("admin", None, 7), "s3cret-value-x")
        self.assertTrue(uc.delete_nas("admin", None, 7))
        self.assertEqual([x[0] for x in uc.admin.lines], ["nas.secret.view", "nas.delete"])

    def test_a_failed_delete_is_not_audited(self):
        uc = make()

        def broken(device):
            raise RuntimeError("database gone")
        uc.admin.delete_nas = broken
        with self.assertRaises(RuntimeError):
            uc.delete_nas("admin", None, 7)
        self.assertEqual(uc.admin.lines, [])


class AuditTests(unittest.TestCase):
    def test_audit_page_fills_from_and_ignores_a_bad_result(self):
        uc = make()
        page = uc.audit_page(result="drop table", hours=None)
        self.assertEqual(uc.directory.asked, "")
        self.assertEqual((page["logins"][0]["from"], page["device_logging"], page["summary"]),
                         ("192.0.2.7", True, {"hours": 24}))
        uc.audit_page(result="reject")
        self.assertEqual(uc.directory.asked, "reject")

    def test_audit_page_validates_paging_and_keeps_summary(self):
        uc = make()
        page = uc.audit_page(page="2", size="50", anchor="90", hours=168)
        self.assertEqual(uc.directory.page_args, (2, 50, 90))
        self.assertEqual(page["pagination"]["total"], 25)
        self.assertEqual(page["summary"], {"hours": 168})
        uc.audit_page(page="-3", size="20000", anchor="invalid")
        self.assertEqual(uc.directory.page_args, (1, 10, None))

    def test_device_limit_policy_uses_user_name_not_sql_user_name(self):
        policy_path = Path(__file__).resolve().parents[3] / "deploy" / "radius" / "dbms_device_limit"
        active_lines = [
            line for line in policy_path.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        ]
        active_text = "\n".join(active_lines)
        self.assertNotIn("%{SQL-User-Name}", active_text)
        self.assertNotIn("COUNT(*) = 0", active_text)
        self.assertIn("%{User-Name}", active_text)
        self.assertIn("%{%{Stripped-User-Name}:-%{User-Name}}", active_text)
        self.assertIn("%{%{Packet-Src-IP-Address}:-%{Packet-Src-IPv6-Address}}", active_text)
        self.assertIn("'%{User-Name}' = '' THEN 'deny'", active_text)
        self.assertIn("LOWER(username)", active_text)
        self.assertIn("nasname IN ('*', '%{%{Packet-Src-IP-Address}:-%{Packet-Src-IPv6-Address}}')", active_text)
        self.assertIn("GROUP BY username", active_text)
        self.assertIn("BOOL_AND(allowed)", active_text)
        self.assertIn('!= "ok"', active_text)

    def test_radius_policies_handle_ipv6_and_cisco_replace_operator(self):
        root = Path(__file__).resolve().parents[3] / "deploy" / "radius"
        expr = "%{%{Packet-Src-IP-Address}:-%{Packet-Src-IPv6-Address}}"
        for name in ("dbms_device_limit", "dbms_huawei_levels", "dbms_dynamic_clients", "postauth_query.pl"):
            content = (root / name).read_text(encoding="utf-8")
            self.assertIn(expr, content, name)
            self.assertNotIn("Packet-Src-IP-v6-Address", content, name)
            self.assertNotIn("LIKE '%", content, name)
        self.assertIn("strpos(nasname, '/') > 0", (root / "dbms_huawei_levels").read_text(encoding="utf-8"))
        self.assertIn("nasname::inet >>=", (root / "dbms_huawei_levels").read_text(encoding="utf-8"))
        for level, attrs in rules.PROFILES.items():
            for attr, op, _val in attrs:
                if attr == "Cisco-AVPair":
                    self.assertEqual(op, ":=", level)


class FailClosedMarkerTests(unittest.TestCase):
    @staticmethod
    def _fake_models():
        class FakeRow(SimpleNamespace):
            pass

        models_mod = mock.MagicMock()
        models_mod.ALL_DEVICES = "*"
        models_mod.NO_DEVICE = "none"
        models_mod.UserDevice = mock.MagicMock(side_effect=lambda **kw: FakeRow(**kw))
        return models_mod

    def test_write_effective_writes_wildcard_or_none_markers(self):
        models_mod = self._fake_models()
        fake = {name: mock.MagicMock() for name in (
            "django.conf", "django.db", "django.db.models",
            "infrastructure.radius.repositories", "infrastructure.radius.selectors", "domain.radius",
        )}
        fake["infrastructure.radius.models"] = models_mod
        with mock.patch.dict(sys.modules, fake):
            sys.modules.pop("infrastructure.radius.services", None)
            from infrastructure.radius import services
            try:
                services._write_effective("alice", {"devices": [], "types": []}, {})
                models_mod.UserDevice.objects.create.assert_called_once_with(username="alice", nasname="none")
                models_mod.UserDevice.reset_mock()
                services._write_effective("alice", {"devices": [], "types": [], "allow_all": True}, {})
                models_mod.UserDevice.objects.create.assert_called_once_with(username="alice", nasname="*")
                models_mod.UserDevice.objects.bulk_create.assert_not_called()

                models_mod.UserDevice.reset_mock()
                services._write_effective("alice", {"devices": [], "types": ["Core"]}, {})
                rows = models_mod.UserDevice.objects.bulk_create.call_args[0][0]
                self.assertEqual([(r.username, r.nasname) for r in rows], [("alice", "none")])

                models_mod.UserDevice.reset_mock()
                services._write_effective("alice", {"devices": ["10.0.0.1"], "types": []}, {})
                rows = models_mod.UserDevice.objects.bulk_create.call_args[0][0]
                self.assertEqual([(r.username, r.nasname) for r in rows], [("alice", "10.0.0.1")])
            finally:
                sys.modules.pop("infrastructure.radius.services", None)

    def test_ensure_all_device_markers_backfills_only_unrestricted_users_and_reports_collisions(self):
        models_mod = self._fake_models()
        models_mod.RadCheck.objects.filter.return_value.values_list.return_value = [
            "alice", "bob", "Bob", "charlie", "dave",
        ]
        models_mod.UserGrant.objects.values_list.return_value = ["charlie"]
        models_mod.UserDevice.objects.values_list.return_value = ["dave"]
        locks_mod = mock.MagicMock()
        locks_mod.advisory_xact_lock.side_effect = lambda *a, **kw: nullcontext()
        fake = {name: mock.MagicMock() for name in (
            "django.conf", "django.db", "django.db.models",
            "infrastructure.radius.repositories", "infrastructure.radius.selectors", "domain.radius",
        )}
        fake["infrastructure.radius.models"] = models_mod
        fake["infrastructure.shared.db_locks"] = locks_mod
        with mock.patch.dict(sys.modules, fake):
            sys.modules.pop("infrastructure.radius.services", None)
            from infrastructure.radius import services
            try:
                missing, collisions = services.ensure_all_device_markers(grant_legacy_all=True)
                models_mod.UserDevice.objects.bulk_create.assert_not_called()
                models_mod.RadCheck.objects.filter.return_value.values_list.return_value = ["alice", "charlie", "dave"]
                services.ensure_all_device_markers()
                models_mod.UserDevice.objects.bulk_create.assert_not_called()
                services.ensure_all_device_markers(grant_legacy_all=True)
            finally:
                sys.modules.pop("infrastructure.radius.services", None)
        self.assertEqual(missing, 3)
        self.assertEqual(collisions, ["bob"])
        created = models_mod.UserDevice.objects.bulk_create.call_args[0][0]
        self.assertEqual([(r.username, r.nasname) for r in created],
                         [("alice", "*")])

    def test_user_devices_selector_hides_wildcard_and_none_rows(self):
        models_mod = self._fake_models()
        models_mod.UserDevice.objects.order_by.return_value.values_list.return_value = [
            ("admin", "*"),
            ("limited", "10.0.0.1"),
            ("empty_type", "none"),
        ]
        fake = {name: mock.MagicMock() for name in (
            "domain.radius", "domain.shared.errors", "domain.audit.entities",
            "domain.radius.entities", "infrastructure.radius.repositories",
        )}
        fake["infrastructure.radius.models"] = models_mod
        with mock.patch.dict(sys.modules, fake):
            sys.modules.pop("infrastructure.radius.selectors", None)
            from infrastructure.radius import selectors
            try:
                unrestricted = set()
                limits = selectors.user_devices(unrestricted)
                self.assertEqual(unrestricted, {"admin"})
                models_mod.RadCheck.objects.filter.return_value.values_list.return_value = [
                    "admin", "limited", "empty_type", "missing"]
                with mock.patch.object(selectors, "user_grants", return_value={}), \
                        mock.patch.object(selectors, "disabled_users", return_value=set()):
                    rows = {row["username"]: row for row in selectors.list_users()}
                self.assertEqual(rows["admin"]["access_mode"], "all")
                self.assertEqual(rows["limited"]["devices"], ["10.0.0.1"])
                self.assertEqual(rows["empty_type"]["access_mode"], "none")
                self.assertEqual(rows["missing"]["access_mode"], "none")
            finally:
                sys.modules.pop("infrastructure.radius.selectors", None)
        self.assertEqual(limits, {"limited": ["10.0.0.1"], "empty_type": []})


if __name__ == "__main__":
    unittest.main()
