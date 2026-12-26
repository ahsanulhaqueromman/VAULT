"""Devices use cases against in-memory fakes:  python -m unittest discover -s tests/unit -t ."""
import unittest
from unittest.mock import Mock

from application.devices.use_cases import DeviceUseCases
from domain.devices.entities import Device
from domain.shared.actor import Actor
from domain.shared.errors import Conflict, NotFound, PermissionDenied, ValidationError
from tests.unit.devices.fakes import FakeBox, FakeInitialBackup, FakeRepo

ADMIN = Actor(id=1, username="admin", is_admin=True)
OPERATOR = Actor(id=2, username="op", is_admin=False)


def payload(**kw):
    base = {"name": "core-1", "ip": "10.0.0.1", "device_type": "cisco_ios", "username": "u", "password": "p"}
    base.update(kw)
    return base


class DeviceUseCaseTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.backup = FakeRepo(), FakeInitialBackup()
        self.uc = DeviceUseCases(self.repo, FakeBox(), self.backup)

    # ---- add ----
    def test_add_encrypts_password_and_records_creator(self):
        d = self.uc.add(payload(), None, OPERATOR)
        stored = self.repo.get(d.id)
        self.assertEqual(stored.password, "enc:p")
        self.assertEqual((stored.created_by_id, stored.created_by_name), (2, "op"))

    def test_add_rejects_duplicate_ip(self):
        self.uc.add(payload(), None, ADMIN)
        with self.assertRaises(Conflict):
            self.uc.add(payload(name="other"), None, ADMIN)

    def test_add_requires_ip_and_type(self):
        with self.assertRaises(ValidationError):
            self.uc.add(payload(ip=""), None, ADMIN)

    def test_add_rejects_special_use_and_bad_commands(self):
        for bad in (payload(ip="127.0.0.1"), payload(ip="0.0.0.1"), payload(username="u" * 151),
                    payload(command="configure terminal"),
                    payload(command="show run; reload"), payload(device_type="other", command=""),
                    payload(port="70000"), payload(device_type="nokia")):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                self.uc.add(bad, None, ADMIN)

    def test_old_vendor_alias_is_normalised(self):
        d = self.uc.add(payload(device_type="cisco"), None, ADMIN)
        self.assertEqual(d.device_type, "cisco_ios")

    def test_saved_login_is_admin_only(self):
        src = self.uc.add(payload(), None, ADMIN)
        with self.assertRaises(PermissionDenied):
            self.uc.add(payload(ip="10.0.0.2", password=""), src.id, OPERATOR)
        d = self.uc.add(payload(ip="10.0.0.2", password="", username=""), src.id, ADMIN)
        self.assertEqual((d.username, d.password), ("u", "enc:p"))

    def test_missing_saved_login(self):
        with self.assertRaises(ValidationError):
            self.uc.add(payload(password=""), 999, ADMIN)

    def test_backup_pause_is_boolean_and_kept_on_ordinary_edit(self):
        d = self.uc.add(payload(backup_enabled=False), None, ADMIN)
        self.assertFalse(d.backup_enabled)
        self.assertEqual(self.uc.start_save_backup([d], ADMIN), (None, "paused"))
        self.assertEqual(self.backup.calls, [])
        d = self.uc.update(d.id, payload(name="renamed", password=""), None, OPERATOR)
        self.assertFalse(self.repo.get(d.id).backup_enabled)
        with self.assertRaises(ValidationError):
            self.uc.set_backup_enabled(d.id, "false")
        d, changed = self.uc.set_backup_enabled(d.id, True)
        self.assertTrue(changed)
        self.assertTrue(d.backup_enabled)
        self.assertEqual(self.repo.get(d.id).password, "enc:p")
        self.assertEqual(self.uc.start_save_backup([d], ADMIN), ("job-1", "started"))

    # ---- update ----
    def test_empty_password_keeps_saved_one(self):
        d = self.uc.add(payload(), None, ADMIN)
        self.uc.update(d.id, payload(name="renamed", password=""), None, OPERATOR)
        stored = self.repo.get(d.id)
        self.assertEqual((stored.name, stored.password), ("renamed", "enc:p"))

    def test_operator_moving_device_must_retype_password(self):
        d = self.uc.add(payload(secret="s"), None, ADMIN)
        with self.assertRaises(PermissionDenied):
            self.uc.update(d.id, payload(ip="10.0.0.9", password=""), None, OPERATOR)
        with self.assertRaises(PermissionDenied):                     # enable secret needed too
            self.uc.update(d.id, payload(ip="10.0.0.9"), None, OPERATOR)
        self.uc.update(d.id, payload(ip="10.0.0.9", secret="s2"), None, OPERATOR)
        self.assertEqual(self.repo.get(d.id).ip, "10.0.0.9")

    def test_admin_may_move_device_keeping_password(self):
        d = self.uc.add(payload(), None, ADMIN)
        self.uc.update(d.id, payload(port=2222, password=""), None, ADMIN)
        self.assertEqual(self.repo.get(d.id).port, 2222)

    def test_update_unknown_and_conflicting(self):
        a = self.uc.add(payload(), None, ADMIN)
        self.uc.add(payload(ip="10.0.0.2"), None, ADMIN)
        with self.assertRaises(NotFound):
            self.uc.update(99, payload(ip="10.0.0.3"), None, ADMIN)
        with self.assertRaises(Conflict):
            self.uc.update(a.id, payload(ip="10.0.0.2"), None, ADMIN)

    # ---- delete ----
    def test_delete_many_needs_ids_or_all(self):
        self.uc.add(payload(), None, ADMIN)
        with self.assertRaises(ValidationError):
            self.uc.delete_many([])
        self.assertEqual(self.uc.delete_many([], delete_all=True), 1)

    def test_delete_returns_device_and_404s(self):
        d = self.uc.add(payload(), None, ADMIN)
        self.assertEqual(self.uc.delete(d.id).ip, "10.0.0.1")
        with self.assertRaises(NotFound):
            self.uc.delete(d.id)

    # ---- import ----
    def test_import_names_skips_and_uses_shared_settings(self):
        self.uc.add(payload(), None, ADMIN)
        result = self.uc.import_lines(payload(ip="", name=""), "10.0.0.1\n10.0.0.5 edge-5\n10.0.0.6, 127.0.0.1\nbad_host",
                                      None, OPERATOR)
        self.assertEqual([(d.ip, d.name) for d in result.created], [("10.0.0.5", "edge-5"), ("10.0.0.6", "")])
        self.assertEqual([s["reason"] for s in result.skipped],
                         ["already in the device list", "reserved / special-use address",
                          "not a valid IP address or hostname"])
        self.assertTrue(all(d.password == "enc:p" for d in result.created))

    def test_import_requires_device_type(self):
        with self.assertRaises(ValidationError):
            self.uc.import_lines(payload(device_type=""), "10.0.0.5", None, ADMIN)

    def test_failed_profile_rolls_back_inventory_before_dispatch(self):
        for lines in (None, "10.0.0.1\n10.0.0.2"):
            self.uc.snmp = Mock()
            self.uc.snmp.assign_device_profile.side_effect = RuntimeError("profile unavailable")
            with self.assertRaises(RuntimeError), self.uc.create_inventory(payload(snmp_profile_id=7), ADMIN, lines=lines):
                self.fail("assignment should have failed")
            self.assertEqual(self.repo.list_all(), [])
            self.assertEqual(self.backup.calls, [])

    def test_audit_failure_rolls_back_but_dispatch_failure_keeps_inventory(self):
        with self.assertRaises(RuntimeError), self.uc.create_inventory(payload(), ADMIN):
            raise RuntimeError("audit failed")
        self.assertFalse(self.repo.list_all())
        with self.uc.create_inventory(payload(), ADMIN, lines="10.0.0.1\n10.0.0.1") as result:
            self.assertEqual(len(result.skipped), 1)
        self.backup.start = Mock(side_effect=RuntimeError("dispatcher unavailable"))
        with self.assertLogs("dbms", level="ERROR"):
            self.assertEqual(self.uc.start_save_backup(result.created, ADMIN), (None, "failed"))
        self.assertEqual(len(self.repo.list_all()), 1)

    def test_initial_backup(self):
        d = self.uc.add(payload(), None, ADMIN)
        self.assertEqual(self.uc.start_save_backup([d], ADMIN), ("job-1", "started"))
        self.assertEqual(self.backup.calls, [([d.id], "admin", False)])
        self.assertEqual(self.uc.start_save_backup([], ADMIN), (None, "not_needed"))
        self.backup.job = "queued"
        self.assertEqual(self.uc.start_save_backup([d], ADMIN)[1], "queued")

    def test_address_change_and_same_ip_replacement_clear_old_readings(self):
        self.uc.snmp = Mock()
        d = self.uc.add(payload(), None, ADMIN)
        self.uc.record_backup_status(d.id, "SUCCESS")
        self.uc.update(d.id, payload(name="renamed"), None, ADMIN)
        self.assertEqual(self.repo.get(d.id).last_status, "SUCCESS")
        self.uc.snmp.reset_device_snapshot.assert_not_called()
        self.uc.snmp.assign_device_profile.assert_not_called()
        for change in ({"hardware_replaced": True}, {"ip": "10.0.0.13"}):
            self.uc.record_backup_status(d.id, "SUCCESS")
            self.uc.update(d.id, payload(**change), None, ADMIN)
            stored = self.repo.get(d.id)
            self.assertEqual((stored.last_status, stored.last_run), ("", None))
            self.uc.snmp.reset_device_snapshot.assert_called_once_with(d.id)
            self.uc.snmp.reset_mock()

    # ---- saved logins ----
    def test_credential_groups_group_by_username_and_password(self):
        self.uc.add(payload(), None, ADMIN)
        self.uc.add(payload(ip="10.0.0.2"), None, ADMIN)
        self.uc.add(payload(ip="10.0.0.3", password="other"), None, ADMIN)
        groups = self.uc.credential_groups()
        self.assertEqual([g.count for g in groups], [2, 1])
        self.assertEqual(groups[0].credential_id, 2)                   # newest device names the group

    def test_reveal_and_apply_login(self):
        src = self.uc.add(payload(), None, ADMIN)
        other = self.uc.add(payload(ip="10.0.0.2", username="x", password="y"), None, ADMIN)
        self.assertEqual(self.uc.reveal_password(src.id)[1], "p")
        with self.assertRaises(NotFound):
            self.uc.reveal_password("nope")
        self.assertEqual(self.uc.apply_login([other.id], "", "", src.id, ADMIN), (1, "u"))
        self.assertEqual(self.repo.get(other.id).password, "enc:p")
        with self.assertRaises(PermissionDenied):
            self.uc.apply_login([other.id], "", "", src.id, OPERATOR)
        with self.assertRaises(ValidationError):
            self.uc.apply_login([other.id], "only-user", "", None, OPERATOR)
        self.assertEqual(self.uc.apply_login([other.id], "n", "pw", None, OPERATOR), (1, "n"))
        # explicit new password takes precedence over an old credential_id
        self.assertEqual(self.uc.apply_login([other.id], "u", "newpw", src.id, ADMIN), (1, "u"))
        self.assertEqual(self.repo.get(other.id).password, "enc:newpw")
        for bad_port in (0, False, True):
            with self.assertRaises(ValidationError):
                self.uc.add(payload(ip="10.0.9.9", port=bad_port), None, ADMIN)
        with self.assertRaises(ValidationError):
            self.uc.add(payload(ip="10.0.9.8", password=12345), None, ADMIN)

    # ---- reads / backup results ----
    def test_list_by_ip_is_numeric(self):
        for ip in ("10.0.0.10", "10.0.0.2", "switch.example"):
            self.uc.add(payload(ip=ip), None, ADMIN)
        self.assertEqual([d.ip for d in self.uc.list_by_ip()], ["10.0.0.2", "10.0.0.10", "switch.example"])

    def test_record_backup_status_updates_name(self):
        d = self.uc.add(payload(), None, ADMIN)
        self.uc.record_backup_status(d.id, "SUCCESS", "x" * 150)
        stored = self.repo.get(d.id)
        self.assertEqual((stored.last_status, len(stored.name)), ("SUCCESS", 100))

    def test_ipv6_and_huawei_smartax_enable(self):
        from domain.devices import rules
        from domain.devices.vendors import get_vendor

        self.assertTrue(get_vendor("huawei_smartax").enable)
        self.assertEqual(rules.parse_lines("2001:db8::20 core-v6\n"), [("2001:db8::20", "core-v6")])
        self.assertEqual(rules.import_skip_reason("2001:db8::20", set()), "")
        self.assertEqual(rules.import_skip_reason("::1", set()), "reserved / special-use address")

        for ip in ("switch.example", "2001:db8::20", "10.0.0.10", "10.0.0.2"):
            self.uc.add(payload(ip=ip), None, ADMIN)
        self.assertEqual(
            [d.ip for d in self.uc.list_by_ip()],
            ["10.0.0.2", "10.0.0.10", "2001:db8::20", "switch.example"],
        )


class DeviceEntityTests(unittest.TestCase):
    def test_label(self):
        self.assertEqual(Device(ip="10.0.0.1", device_type="huawei").label, "10.0.0.1 (10.0.0.1)")


if __name__ == "__main__":
    unittest.main()
