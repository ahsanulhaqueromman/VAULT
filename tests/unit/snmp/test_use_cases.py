"""Unit tests for SNMPv2c use cases, rules and scheduling settings (no Django, no database)."""
import copy
import unittest
from datetime import datetime, timedelta, timezone

from application.snmp.use_cases import SnmpUseCases
from domain.devices.entities import Device
from domain.scheduling import rules as sched_rules
from domain.shared.errors import Conflict, NotFound, ValidationError
from domain.snmp import rules
from domain.snmp.live_pages import port_window
from domain.snmp.entities import InterfaceRow, NeighborRow, SnmpSnapshot
from tests.unit.devices.fakes import FakeBox


class FakeClock:
    def __init__(self, start=None):
        self.now = start or datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + timedelta(seconds=seconds)


class FakeDevices:
    def __init__(self, devices=()):
        self.by_id = {d.id: d for d in devices}

    def devices_by_id(self):
        return [copy.deepcopy(self.by_id[k]) for k in sorted(self.by_id)]

    def get_device(self, pk):
        if pk not in self.by_id:
            raise NotFound("Device not found")
        return copy.deepcopy(self.by_id[pk])


class FakeSnmpRepo:
    live_port_window = staticmethod(port_window)

    def __init__(self, devices=()):
        self.profiles = {}
        self.next_pid = 1
        self.dev_snmp = {}
        self.devices = devices

    def list_profiles(self):
        return sorted(
            [copy.deepcopy(p) for p in self.profiles.values()],
            key=lambda p: (not p.is_default, p.name.lower(), p.id),
        )

    def get_profile(self, profile_id):
        p = self.profiles.get(profile_id)
        return copy.deepcopy(p) if p else None

    def get_default_profile(self):
        for p in self.profiles.values():
            if p.is_default:
                return copy.deepcopy(p)
        return None

    def profile_name_in_use(self, name, exclude_id=None):
        return any(p.name.lower() == name.lower() and p.id != exclude_id for p in self.profiles.values())

    def save_profile(self, profile):
        if profile.is_default:
            for p in self.profiles.values():
                if p.id != profile.id:
                    p.is_default = False
        if profile.id is None:
            profile.id = self.next_pid
            self.next_pid += 1
        self.profiles[profile.id] = copy.deepcopy(profile)
        return copy.deepcopy(profile)

    def delete_profile(self, profile_id):
        self.profiles.pop(profile_id, None)
        for cfg in self.dev_snmp.values():
            if cfg.profile_id == profile_id:
                cfg.profile_id = None
                cfg.profile_name = ""

    def get_device_snmp(self, device_id):
        c = self.dev_snmp.get(device_id)
        return copy.deepcopy(c) if c else None

    def list_device_snmp(self, device_ids=None):
        if device_ids is None:
            return {k: copy.deepcopy(v) for k, v in self.dev_snmp.items()}
        wanted = set(device_ids)
        return {k: copy.deepcopy(v) for k, v in self.dev_snmp.items() if k in wanted}

    def live_scope(self, device_id, ip):
        cfg = self.get_device_snmp(device_id)
        if cfg and not cfg.enabled:
            raise Conflict("SNMP disabled")
        profile = self.get_profile(cfg.profile_id) if cfg and cfg.profile_id else self.get_default_profile()
        settings = tuple(v for k, v in vars(cfg).items() if k.endswith("_override")) if cfg else ()
        return (ip, settings, repr(profile)), cfg, profile

    def save_live_ports(self, device_id, ip, ports, at, counts=None, *, expected_scope):
        self.indexed = ports
        if counts and device_id in self.dev_snmp:
            cfg = self.dev_snmp[device_id]
            cfg.port_count, cfg.ports_up, cfg.ports_other = counts

    def begin_poll(self, device_id, expected_ip):
        if self.devices.get_device(device_id).ip != expected_ip:
            raise Conflict("Device address changed during polling")
        return "test-attempt"

    def save_device_snmp(self, cfg, *, expected_ip=None, snapshot=None, is_poll=False, reset_snapshot=False,
                         poll_token=None):
        if expected_ip is not None and self.devices.get_device(cfg.device_id).ip != expected_ip:
            raise Conflict("Device address changed during polling")
        if cfg.profile_id and cfg.profile_id in self.profiles:
            cfg.profile_name = self.profiles[cfg.profile_id].name
        else:
            cfg.profile_name = ""
        self.dev_snmp[cfg.device_id] = copy.deepcopy(cfg)
        return copy.deepcopy(cfg)

    def list_open_reboots(self, limit=10):
        open_rows = [c for c in self.dev_snmp.values() if c.enabled and c.reboot_open]
        open_rows.sort(key=lambda c: c.reboot_detected_at, reverse=True)
        out = []
        for c in open_rows[:limit]:
            d = self.devices.by_id.get(c.device_id)
            out.append(
                {
                    "device_id": c.device_id,
                    "name": d.name if d else "",
                    "ip": d.ip if d else "",
                    "reboot_detected_at": c.reboot_detected_at,
                    "reboot_prev_uptime_cs": c.reboot_prev_uptime_cs,
                    "uptime_cs": c.uptime_cs,
                }
            )
        return out, len(open_rows)

    def list_open_health_alerts(self, limit=10, *, newest_first=False):
        open_rows = [
            c for c in self.dev_snmp.values()
            if c.enabled and (c.psu_alert_open or c.slot_alert_open or c.cpu_alert_open or c.temp_alert_open)
        ]
        if newest_first:
            open_rows.sort(key=lambda c: (c.last_poll_at is not None, c.last_poll_at, c.device_id), reverse=True)
        else:
            open_rows.sort(key=lambda c: (not c.psu_alert_open, not c.slot_alert_open, not c.temp_alert_open, -(c.cpu_percent or 0)))
        out = []
        for c in open_rows[:limit]:
            d = self.devices.by_id.get(c.device_id)
            out.append(
                {
                    "device_id": c.device_id,
                    "name": d.name if d else "",
                    "ip": d.ip if d else "",
                    "psu_total": c.psu_total,
                    "psu_on": c.psu_on,
                    "psu_down": c.psu_down,
                    "psu_detail": c.psu_detail,
                    "slot_total": c.slot_total,
                    "slot_on": c.slot_on,
                    "slot_down": c.slot_down,
                    "slot_detail": c.slot_detail,
                    "stack_source": c.stack_source,
                    "stack_status": c.stack_status,
                    "last_status": c.last_status,
                    "cpu_percent": c.cpu_percent,
                    "temperature_c": c.temperature_c,
                    "temperature_detail": c.temperature_detail,
                    "psu_alert_open": c.psu_alert_open,
                    "slot_alert_open": c.slot_alert_open,
                    "cpu_alert_open": c.cpu_alert_open,
                    "temp_alert_open": c.temp_alert_open,
                    "last_poll_at": c.last_poll_at,
                }
            )
        return out, len(open_rows)

    def unpolled_devices(self, page, size):
        rows = []
        for d in self.devices.devices_by_id():
            cfg = self.dev_snmp.get(d.id)
            if cfg and (not cfg.enabled or cfg.last_status not in ("", "FAILED")):
                continue
            rows.append({"id": d.id, "name": d.name, "ip": d.ip, "poll_failed": bool(cfg and cfg.last_status == "FAILED")})
        rows.sort(key=lambda r: (not r["poll_failed"], r["name"], r["ip"], r["id"]))
        pages = max(1, -(-len(rows) // size))
        page = min(page, pages)
        return {"rows": rows[(page-1)*size:page*size], "total": len(rows), "page": page, "pages": pages, "size": size}

    def fleet_summary(self, limit=5):
        polled_rows = [c for c in self.dev_snmp.values() if c.enabled and c.last_status]
        ok_rows = [c for c in polled_rows if c.last_status == "OK"]
        psu_total = sum(c.psu_total for c in polled_rows)
        psu_on = sum(c.psu_on for c in polled_rows)
        ports_total = sum(c.port_count for c in polled_rows)
        ports_up = sum(c.ports_up for c in polled_rows)
        temps = [c.temperature_c for c in polled_rows if c.temperature_c is not None]
        cpus = [c.cpu_percent for c in polled_rows if c.cpu_percent is not None]

        hot = sorted(
            [c for c in ok_rows if c.temperature_c is not None],
            key=lambda c: (-c.temperature_c, c.device_id),
        )[:limit]
        busy = sorted(
            [c for c in ok_rows if c.cpu_percent is not None or c.psu_total > 0],
            key=lambda c: (not c.psu_alert_open, not c.cpu_alert_open, -(c.cpu_percent or 0), c.device_id),
        )[:limit]

        def _row(c):
            d = self.devices.by_id.get(c.device_id)
            return {"device_id": c.device_id, "name": d.name if d else "", "ip": d.ip if d else ""}

        return {
            "polled": len(polled_rows),
            "ok": len(ok_rows),
            "failed": sum(1 for c in polled_rows if c.last_status == "FAILED"),
            "psu_total": psu_total,
            "psu_on": psu_on,
            "psu_down": max(0, psu_total - psu_on),
            "ports_total": ports_total,
            "ports_up": ports_up,
            "ports_down": max(0, ports_total - ports_up),
            "psu_alert_devices": sum(1 for c in polled_rows if c.psu_alert_open),
            "cpu_alert_devices": sum(1 for c in polled_rows if c.cpu_alert_open),
            "temp_alert_devices": sum(1 for c in polled_rows if c.temp_alert_open),
            "max_temp_c": max(temps) if temps else None,
            "max_cpu_percent": max(cpus) if cpus else None,
            "hottest": [
                {**_row(c), "model_name": c.model_name, "temperature_c": c.temperature_c, "temp_alert_open": c.temp_alert_open}
                for c in hot
            ],
            "busiest": [
                {
                    **_row(c),
                    "model_name": c.model_name,
                    "cpu_percent": c.cpu_percent,
                    "cpu_alert_open": c.cpu_alert_open,
                    "psu_total": c.psu_total,
                    "psu_on": c.psu_on,
                    "psu_alert_open": c.psu_alert_open,
                }
                for c in busy
            ],
        }

    def acknowledge_reboot(self, device_id, ack_at):
        c = self.dev_snmp.get(device_id)
        if not c or not c.reboot_open:
            return False
        c.reboot_ack_at = ack_at
        return True

    def acknowledge_all_reboots(self, ack_at):
        n = 0
        for c in self.dev_snmp.values():
            if c.enabled and c.reboot_open:
                c.reboot_ack_at = ack_at
                n += 1
        return n

    def reevaluate_cpu_alerts(self, threshold: int) -> int:
        changed = 0
        for c in self.dev_snmp.values():
            if c.enabled and c.cpu_percent is not None:
                want = c.cpu_percent >= threshold
                if c.cpu_alert_open != want:
                    c.cpu_alert_open = want
                    changed += 1
        return changed


class FakeSnmpClient:
    def __init__(self):
        self.inv_calls = []
        self.live_calls = []
        self.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            sys_descr="Cisco IOS Software, Version 17.6.3",
            model_name="C9300-48P",
            serial_number="FCW2244L0AA",
            os_version="17.6.3",
            uptime_cs=500000,
            port_count=48,
            ports_up=30,
        )
        self.next_live = (
            [
                InterfaceRow(1, "Gi1/0/1", "GigabitEthernet1/0/1", "Uplink", 6, "up", "up", 1000, 1500, "00:11:22:33:44:55", 0, 0, 0, 0, True),
                InterfaceRow(2, "Gi1/0/2", "GigabitEthernet1/0/2", "", 6, "up", "down", 1000, 1500, "", 0, 0, 0, 0, True),
                InterfaceRow(3, "Vl1", "Vlan1", "", 53, "up", "up", 1000, 1500, "", 0, 0, 0, 0, False),
            ],
            [NeighborRow("LLDP", "Gi1/0/1", "core-rtr-01", "Te0/0/1", "10.252.0.1", "Cisco IOS-XE")],
        )
        self.raise_err = None

    def poll_inventory(self, target):
        self.inv_calls.append(target)
        if self.raise_err:
            raise self.raise_err
        return self.next_snap

    def poll_live(self, target):
        self.live_calls.append(target)
        if self.raise_err:
            raise self.raise_err
        return self.next_live


class FakeRackSync:
    def __init__(self):
        self.calls = []

    def sync_device_hardware(self, device_id, model_name, serial_number, port_count):
        self.calls.append((device_id, model_name, serial_number, port_count))
        return 1


class FakeSettingsStore:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get(self, key):
        return self.values.get(key, "")


class SnmpUseCaseTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.devs = FakeDevices([
            Device(id=1, ip="10.252.0.10", device_type="cisco_ios", name="core-sw-01"),
            Device(id=2, ip="10.252.0.11", device_type="huawei", name="dist-sw-02"),
        ])
        self.repo = FakeSnmpRepo(self.devs)
        self.client = FakeSnmpClient()
        self.rack_sync = FakeRackSync()
        self.settings = FakeSettingsStore({"snmp_reboot_alert": "1"})
        self.uc = SnmpUseCases(
            repo=self.repo,
            devices=self.devs,
            client=self.client,
            box=FakeBox(),
            clock=self.clock,
            rack_sync=self.rack_sync,
            settings_store=self.settings,
        )

    def test_huawei_stack_presence_loss_role_change_and_unavailable(self):
        def poll(members, serial="STACK-SERIAL-A", **kwargs):
            return self.uc.record_poll_result(2, SnmpSnapshot(
                model_name="S5735-L48P4XE-A-V2", serial_number=serial, stack_checked=True,
                stack_members=members, stack_table="legacy", **kwargs))
        both = {"0": "Master", "1": "Standby"}
        first = poll(both, psu_total=2, psu_on=2, port_count=100, ports_up=59,
                     slot_total=2, slot_on=2, slot_detail="MPU Board 0: OK, MPU Board 1: OK")
        self.assertEqual((first.slot_total, first.slot_on, first.slot_alert_open), (2, 2, False))
        self.assertNotIn("MPU Board", first.slot_detail)  # no duplicate board rows
        self.assertTrue(all(not r["confirmed"] for r in first.stack_inventory["members"].values()))
        learned = poll(both)
        self.assertTrue(all(r["confirmed"] for r in learned.stack_inventory["members"].values()))
        self.uc.create_profile({"name": "RO", "is_default": True, "community": "unit-test"})
        target = dict(self.uc.due_targets())[2]
        self.assertEqual((target.stack_hint, target.stack_table), (True, "legacy"))
        switched = poll({"0": "Standby", "1": "Master"}, serial="STACK-SERIAL-B")
        self.assertEqual((switched.slot_total, switched.slot_on, switched.slot_alert_open), (2, 2, False))
        self.assertEqual(switched.stack_rows[1]["role"], "Master")
        # Incomplete identity information on a master switchover is not a
        # confirmed whole-device replacement.
        id_missing = self.uc.record_poll_result(2, SnmpSnapshot(serial_number="STACK-SERIAL-C"))
        self.assertEqual((id_missing.stack_status, id_missing.slot_total, id_missing.slot_on), ("UNAVAILABLE", 2, 2))
        pending = poll(None)
        self.assertEqual((pending.stack_status, pending.slot_total, pending.slot_on, pending.slot_alert_open),
                         ("UNAVAILABLE", 2, 2, False))
        missing = poll({"1": "Master"})
        self.assertEqual((missing.stack_status, missing.slot_total, missing.slot_on, missing.slot_alert_open),
                         ("OK", 2, 1, True))
        self.assertIn("Stack member 0 (Standby): DOWN", missing.slot_detail)
        self.assertEqual((missing.psu_total, missing.psu_on, missing.port_count, missing.ports_up), (2, 2, 100, 59))
        if_unavailable = poll(None)
        self.assertTrue(if_unavailable.slot_alert_open)
        self.assertEqual(if_unavailable.stack_status, "UNAVAILABLE")
        failed = self.uc.record_poll_result(2, error="timeout")
        self.assertEqual((failed.stack_status, failed.last_status, failed.slot_on, failed.slot_alert_open),
                         ("UNAVAILABLE", "FAILED", 1, True))
        restored = poll(both)
        self.assertEqual((restored.stack_status, restored.slot_total, restored.slot_on, restored.slot_alert_open),
                         ("OK", 2, 2, False))
        self.assertTrue(all(not r["missing"] for r in restored.stack_rows))

    def test_css_visibility_baseline_loss_staleness_and_recovery_without_role_or_health_guess(self):
        self.uc.create_profile({"name": "RO", "is_default": True, "community": "unit-test"})

        def poll(members, table="css-presence", **kwargs):
            return self.uc.record_poll_result(2, SnmpSnapshot(stack_checked=True, stack_members=members,
                                                              stack_table=table, **kwargs))

        both = {"1": "", "2": ""}
        first = poll(both, psu_total=2, psu_on=2, port_count=100, ports_up=59)
        self.assertEqual((first.stack_source, first.slot_total, first.slot_on, first.slot_alert_open),
                         ("css-presence", 2, 2, False))
        self.assertEqual(first.slot_detail, "CSS frame 1: PRESENT, CSS frame 2: PRESENT")
        self.assertTrue(all(row["role"] == "" for row in first.stack_rows))
        poll(both)
        self.assertEqual(dict(self.uc.due_targets())[2].stack_table, "css-presence")

        alternate = poll({"1": "Master"}, table="legacy")
        self.assertEqual((alternate.stack_source, alternate.stack_status, alternate.slot_on, alternate.slot_alert_open),
                         ("css-presence", "UNAVAILABLE", 2, False))
        missing = poll({"1": ""})
        self.assertEqual((missing.stack_status, missing.slot_total, missing.slot_on, missing.slot_alert_open),
                         ("OK", 2, 1, True))
        self.assertEqual(missing.slot_detail, "CSS frame 2: MISSING, CSS frame 1: PRESENT")
        self.assertEqual((missing.psu_total, missing.psu_on, missing.port_count, missing.ports_up), (2, 2, 100, 59))
        notice = self.uc.health_notice()
        self.assertEqual(notice["severity"], "warning")
        self.assertIn("stack visibility warning", notice["title"])
        self.assertIn("physical health not reported", notice["detail"])
        self.assertIn("CSS frame 2: MISSING", notice["detail"])
        self.assertNotIn("DOWN", notice["detail"])
        unavailable = poll(None)
        self.assertEqual((unavailable.stack_status, unavailable.slot_on, unavailable.slot_alert_open),
                         ("UNAVAILABLE", 1, True))
        self.assertIn("last-known stack state", self.uc.health_notice()["detail"])
        failed = self.uc.record_poll_result(2, error="timeout")
        self.assertEqual((failed.stack_status, failed.last_status, failed.slot_on, failed.slot_alert_open),
                         ("UNAVAILABLE", "FAILED", 1, True))
        self.assertEqual(self.uc.health_notice()["severity"], "warning")
        restored = poll(both)
        self.assertEqual((restored.stack_source, restored.stack_status, restored.slot_on, restored.slot_alert_open),
                         ("css-presence", "OK", 2, False))
        self.assertIsNone(self.uc.health_notice())

    def test_css_visibility_does_not_downgrade_other_confirmed_faults(self):
        row = {"device_id": 7, "name": "switch", "stack_source": "css-presence",
               "slot_alert_open": True, "slot_total": 2, "slot_on": 1, "slot_detail": "CSS frame 2: MISSING"}
        self.assertEqual(rules.health_notice(1, [row])["severity"], "warning")
        self.assertEqual(rules.health_notice(1, [{**row, "psu_alert_open": True}])["severity"], "critical")
        self.assertEqual(rules.health_notice(1, [{**row, "stack_source": "legacy"}])["severity"], "critical")

    def test_stack_singleton_only_discovery_does_not_pin_table_hint(self):
        self.uc.create_profile({"name": "RO", "is_default": True, "community": "unit-test"})
        singleton = self.uc.record_poll_result(2, SnmpSnapshot(
            stack_checked=True, stack_members={"0": "Master"}, stack_table="modern"))
        self.assertEqual(singleton.stack_inventory, {"table": "modern"})
        self.assertEqual(dict(self.uc.due_targets())[2].stack_table, "")
        learned = self.uc.record_poll_result(2, SnmpSnapshot(
            stack_checked=True, stack_members={"0": "Master", "1": "Standby"}, stack_table="legacy"))
        self.assertEqual(learned.slot_total, 2)
        self.assertEqual(dict(self.uc.due_targets())[2].stack_table, "legacy")

    def test_stack_first_observation_cannot_establish_missing_and_modular_unchanged(self):
        self.uc.record_poll_result(2, SnmpSnapshot(stack_checked=True, stack_members={"0": "Master", "1": "Standby"},
                                                   stack_table="legacy"))
        result = self.uc.record_poll_result(2, SnmpSnapshot(stack_checked=True, stack_members={"0": "Master"},
                                                            stack_table="legacy"))
        self.assertFalse(result.slot_alert_open)
        self.assertEqual(result.slot_total, 1)
        result = self.uc.record_poll_result(1, SnmpSnapshot(slot_total=3, slot_on=2, slot_detail="RSP1: DOWN"))
        self.assertTrue(result.slot_alert_open)
        self.assertEqual((result.slot_total, result.slot_on, result.slot_detail, result.stack_status),
                         (3, 2, "RSP1: DOWN", ""))
        self.assertEqual(self.uc.record_poll_result(1, SnmpSnapshot()).slot_detail, "RSP1: DOWN")
        self.assertEqual(self.uc.record_poll_result(1, SnmpSnapshot()).stack_rows, [])

    def test_profile_crud_default_exclusivity_and_encrypted_community(self):
        p1 = self.uc.create_profile({"name": "Core-RO", "community": "bdren-sec", "is_default": True})
        self.assertEqual(p1.community, "enc:bdren-sec")
        self.assertTrue(p1.is_default)

        with self.assertRaises(Conflict):
            self.uc.create_profile({"name": "core-ro", "community": "other"})

        p2 = self.uc.create_profile({"name": "Edge-RO", "community": "edge-sec", "port": 1161, "is_default": True})
        self.assertTrue(p2.is_default)
        self.assertFalse(self.repo.get_profile(p1.id).is_default)

        # Updating without community preserves existing encrypted community
        p2_up = self.uc.update_profile(p2.id, {"name": "Edge-RO-2", "port": 161, "is_default": True})
        self.assertEqual(p2_up.community, "enc:edge-sec")

    def test_target_resolution_override_and_disabled(self):
        p_def = self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        p_alt = self.uc.create_profile({"name": "Alt-RO", "community": "alt-comm", "port": 1161})
        self.uc.update_device_snmp(1, {"enabled": True, "profile_id": p_alt.id, "community_override": "dev-comm", "port_override": 2161})
        self.uc.update_device_snmp(2, {"enabled": False})

        targets = dict(self.uc.due_targets())
        self.assertEqual(set(targets), {1})
        self.assertEqual(targets[1].community, "dev-comm")
        self.assertEqual(targets[1].port, 2161)

        # Clear override -> falls back to p_alt, then disabling re-enabled device 2 inherits default
        self.uc.update_device_snmp(1, {"enabled": True, "profile_id": p_alt.id, "clear_override": True})
        self.uc.update_device_snmp(2, {"enabled": True})
        targets = dict(self.uc.due_targets())
        self.assertEqual(targets[1].community, "alt-comm")
        self.assertEqual(targets[1].port, 1161)
        self.assertEqual(targets[2].community, p_def.community[4:])

    def test_poll_reboot_detection_acknowledge_and_wraparound_guard(self):
        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        # Initial poll: 100,000 cs (~16.6 min)
        self.client.next_snap = SnmpSnapshot(sys_name="core-sw-01", model_name="C9300-48P", serial_number="SN1", uptime_cs=100000, port_count=48, ports_up=24)
        cfg = self.uc.poll_device(1)
        self.assertEqual(cfg.last_status, "OK")
        self.assertFalse(cfg.reboot_open)

        # Normal poll: uptime increased
        self.clock.advance(1800)
        self.client.next_snap = SnmpSnapshot(sys_name="core-sw-01", uptime_cs=280000, port_count=48, ports_up=25)
        cfg = self.uc.poll_device(1)
        self.assertFalse(cfg.reboot_open)

        # Reboot: uptime dropped to 4,000 cs
        self.clock.advance(1800)
        self.client.next_snap = SnmpSnapshot(sys_name="core-sw-01", uptime_cs=4000, port_count=48, ports_up=20)
        cfg = self.uc.poll_device(1)
        self.assertTrue(cfg.reboot_open)
        self.assertEqual(cfg.reboot_prev_uptime_cs, 280000)

        notice = self.uc.reboot_notice()
        self.assertIsNotNone(notice)
        self.assertEqual(notice["severity"], "warning")
        self.assertEqual(notice["count"], 1)

        self.uc.acknowledge_reboot(1)
        self.assertEqual(self.uc.open_reboots()["count"], 0)
        self.assertIsNone(self.uc.reboot_notice())

        # 32-bit TimeTicks wraparound (~497.1 days) must NOT trigger a reboot alert
        self.assertFalse(rules.detect_reboot(rules.TIMETICKS_WRAP - 50000, 100000, elapsed_seconds=1500))

    def test_live_cache_and_rack_sync(self):
        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        res1 = self.uc.live_device(1, fresh=False)
        self.assertFalse(res1["cached"])
        self.assertEqual((res1["port_count"], res1["ports_up"]), (2, 1))
        self.assertEqual(len(self.client.live_calls), 1)

        res2 = self.uc.live_device(1, fresh=False)
        self.assertTrue(res2["cached"])
        self.assertEqual(len(self.client.live_calls), 1)

        res3 = self.uc.live_device(1, fresh=True)
        self.assertFalse(res3["cached"])
        self.assertEqual(len(self.client.live_calls), 2)

        # Rack sync pulls SNMP inventory automatically if needed
        sync_res = self.uc.sync_device_to_rack(1)
        self.assertEqual(sync_res["updated"], 1)
        self.assertEqual(sync_res["model_name"], "C9300-48P")
        self.assertEqual(self.rack_sync.calls[0], (1, "C9300-48P", "FCW2244L0AA", 48))

    def test_live_page_snapshot_owner_device_expiry_and_no_extra_poll(self):
        from unittest.mock import patch
        self.uc.create_profile({"name":"Default page RO","community":"page-comm","is_default":True})
        first=self.uc.live_device_page(1,owner_id=7,page=1,size=10)
        token=first["snapshot"]
        self.assertEqual(first["total"],len(self.client.next_live[0]))
        self.assertEqual(len(self.client.live_calls),1)
        with patch("application.snmp.use_cases.time.monotonic",return_value=self.uc._live_pages[token]["ts"]+31):
            page=self.uc.live_device_page(1,owner_id=7,snapshot=token,page=2,size=10,query="Gi")
            self.assertEqual(page["snapshot"],token)
            self.assertEqual(len(self.client.live_calls),1)
            for device,owner,invalid in ((2,7,token),(1,8,token),(1,7,"wrong-token"),(1,7,"")):
                with self.assertRaises(Conflict):
                    self.uc.live_device_page(device,owner_id=owner,snapshot=invalid,page=1)
                self.assertEqual(len(self.client.live_calls),1)
        with patch("application.snmp.use_cases.time.monotonic",return_value=self.uc._live_pages[token]["ts"]+601):
            with self.assertRaises(Conflict):
                self.uc.live_device_page(1,owner_id=7,snapshot=token,page=1)
            self.assertEqual(len(self.client.live_calls),1)
        with self.assertRaises(ValidationError):
            self.uc.live_device_page(1,owner_id=7,page=2)
        self.assertEqual(len(self.client.live_calls),1)

    def test_auto_open_reuses_existing_owner_snapshot_without_extending_age(self):
        from unittest.mock import patch
        self.uc.create_profile({"name":"Reopen page RO","community":"page-comm","is_default":True})
        initial=self.uc.live_device_page(1,owner_id=7,prefer_cached=True)
        token=initial["snapshot"];created=self.uc._live_pages[token]["ts"]
        with patch("application.snmp.use_cases.time.monotonic",return_value=created+100):
            reopened=self.uc.live_device_page(1,owner_id=7,prefer_cached=True,query="Gi")
            self.assertEqual(reopened["snapshot"],token)
            self.assertEqual(reopened["polled_at"],initial["polled_at"])
            self.assertTrue(reopened["cached"])
            self.assertEqual(len(self.client.live_calls),1)
            self.assertEqual(self.uc._live_pages[token]["ts"],created)
            self.assertEqual(len(self.uc._live_pages),1)
            other=self.uc.live_device_page(1,owner_id=8,prefer_cached=True)
            self.assertNotEqual(other["snapshot"],token)
            self.assertEqual(len(self.client.live_calls),2)
        with patch("application.snmp.use_cases.time.monotonic",return_value=created+601):
            expired=self.uc.live_device_page(1,owner_id=7,prefer_cached=True)
            self.assertNotEqual(expired["snapshot"],token)
            self.assertEqual(len(self.client.live_calls),3)
        fresh=self.uc.live_device_page(1,owner_id=7,prefer_cached=True,fresh=True)
        self.assertNotEqual(fresh["snapshot"],expired["snapshot"])
        self.assertEqual(len(self.client.live_calls),4)
        self.uc.update_device_snmp(1,{"enabled":False})
        with self.assertRaises(Conflict):
            self.uc.live_device_page(1,owner_id=7,prefer_cached=True)
        self.assertEqual(len(self.client.live_calls),4)

    def test_live_page_scope_invalidation_and_immutable_refresh(self):
        profile=self.uc.create_profile({"name":"Snapshot RO","community":"page-comm","is_default":True})
        one=self.uc.live_device_page(1,owner_id=7)
        two=self.uc.live_device_page(1,owner_id=7,fresh=True)
        self.assertNotEqual(one["snapshot"],two["snapshot"])
        self.assertEqual(len(self.client.live_calls),2)
        self.assertEqual(self.uc.live_device_page(1,owner_id=7,snapshot=one["snapshot"])["polled_at"],one["polled_at"])
        self.uc.update_profile(profile.id,{"name":"Snapshot RO","community":"new-community","is_default":True})
        with self.assertRaises(Conflict):
            self.uc.live_device_page(1,owner_id=7,snapshot=one["snapshot"])
        self.assertEqual(len(self.client.live_calls),2)

    def test_live_page_budget_evicts_old_snapshots_without_polling(self):
        from unittest.mock import patch
        self.uc.create_profile({"name":"Bounded snapshot","community":"page-comm","is_default":True})
        with patch("application.snmp.use_cases.LIVE_PAGE_MAX_ENTRIES",2):
            first=self.uc.live_device_page(1,owner_id=7)["snapshot"]
            second=self.uc.live_device_page(1,owner_id=7)["snapshot"]
            third=self.uc.live_device_page(1,owner_id=7)["snapshot"]
            self.assertEqual(len(self.uc._live_pages),2)
            self.assertEqual(len(self.client.live_calls),1)
            with self.assertRaises(Conflict):
                self.uc.live_device_page(1,owner_id=7,snapshot=first)
            self.assertEqual(self.uc.live_device_page(1,owner_id=7,snapshot=second)["snapshot"],second)
            self.assertEqual(self.uc.live_device_page(1,owner_id=7,snapshot=third)["snapshot"],third)
            self.assertEqual(len(self.client.live_calls),1)

    def test_scheduling_snmp_settings_validation(self):
        out = sched_rules.clean_settings(
            {
                "workers": 10,
                "snmp_poll_on": True,
                "snmp_poll_minutes": "60",
                "snmp_reboot_alert": False,
                "snmp_health_alert": True,
                "snmp_cpu_threshold": 85,
            },
            dict(sched_rules.DEFAULTS, workers="10"),
            max_workers=50,
        )
        self.assertEqual(out["snmp_poll_on"], "1")
        self.assertEqual(out["snmp_poll_minutes"], "60")
        self.assertEqual(out["snmp_reboot_alert"], "0")
        self.assertEqual(out["snmp_health_alert"], "1")
        self.assertEqual(out["snmp_cpu_threshold"], "85")
        for bad in ({"snmp_poll_minutes": "7"}, {"snmp_cpu_threshold": 40}, {"snmp_cpu_threshold": 100}):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                sched_rules.clean_settings(
                    {"workers": 10, **bad},
                    dict(sched_rules.DEFAULTS, workers="10"),
                    max_workers=50,
                )

    def test_classified_fru_inventory_clears_obsolete_totals_but_transient_misses_do_not(self):
        self.uc.record_poll_result(1, SnmpSnapshot(psu_total=22, psu_on=22, psu_detail="10GBASE-SR: ON"))
        cfg = self.uc.record_poll_result(1, SnmpSnapshot(fru_inventory_read=True))
        self.assertEqual((cfg.psu_total, cfg.psu_on, cfg.psu_detail, cfg.psu_alert_open), (0, 0, "", False))
        fault = SnmpSnapshot(psu_total=2, psu_on=1, psu_detail="PS1: ON, PS2: DOWN")
        self.uc.record_poll_result(1, fault)
        for snapshot in (None, SnmpSnapshot(cpu_percent=11)):
            cfg = self.uc.record_poll_result(1, snapshot, error="timeout")
            self.assertEqual((cfg.psu_total, cfg.psu_on, cfg.psu_detail), (2, 1, fault.psu_detail))
            self.assertTrue(cfg.psu_alert_open)

    def test_installed_supply_does_not_imply_healthy_or_clear_a_fault(self):
        present = SnmpSnapshot(psu_detail="0/PM0/SP: PRESENT")
        cfg = self.uc.record_poll_result(1, present)
        self.assertEqual((cfg.psu_total, cfg.psu_down, cfg.psu_detail), (0, 0, present.psu_detail))
        self.assertFalse(cfg.psu_alert_open)
        fault = SnmpSnapshot(psu_total=1, psu_on=0, psu_detail="0/PM0/SP: DOWN")
        self.uc.record_poll_result(1, fault)
        for snapshot in (present, SnmpSnapshot(fru_inventory_read=True)):
            cfg = self.uc.record_poll_result(1, snapshot)
            self.assertTrue(cfg.psu_alert_open)
            self.assertEqual(cfg.psu_detail, fault.psu_detail)

    def test_psu_and_cpu_health_alerts_open_and_auto_clear(self):
        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        self.settings.values["snmp_health_alert"] = "1"
        self.settings.values["snmp_cpu_threshold"] = "80"

        # Healthy poll: 2/2 PSUs ON, CPU 35%, 20/24 ports up (4 down)
        self.client.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            uptime_cs=100000,
            port_count=24,
            ports_up=20,
            psu_total=2,
            psu_on=2,
            psu_detail="PSU-1: ON, PSU-2: ON",
            cpu_percent=35,
        )
        cfg = self.uc.poll_device(1)
        self.assertEqual(cfg.ports_down, 4)
        self.assertEqual(cfg.psu_down, 0)
        self.assertFalse(cfg.psu_alert_open)
        self.assertFalse(cfg.cpu_alert_open)
        self.assertIsNone(self.uc.health_notice())

        # PSU-2 fails and CPU spikes to 92%
        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            uptime_cs=160000,
            port_count=24,
            ports_up=18,
            psu_total=2,
            psu_on=1,
            psu_detail="PSU-1: ON, PSU-2: DOWN",
            cpu_percent=92,
        )
        cfg = self.uc.poll_device(1)
        self.assertTrue(cfg.psu_alert_open)
        self.assertTrue(cfg.cpu_alert_open)
        self.assertEqual(cfg.psu_down, 1)
        self.assertEqual(cfg.ports_down, 6)
        notice = self.uc.health_notice()
        self.assertIsNotNone(notice)
        self.assertEqual(notice["severity"], "critical")
        self.assertIn("PSU 1/2 ON", notice["detail"])
        self.assertIn("CPU 92%", notice["detail"])

        # Recovery auto-clears both alerts
        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            uptime_cs=220000,
            port_count=24,
            ports_up=24,
            psu_total=2,
            psu_on=2,
            psu_detail="PSU-1: ON, PSU-2: ON",
            cpu_percent=42,
        )
        cfg = self.uc.poll_device(1)
        self.assertFalse(cfg.psu_alert_open)
        self.assertFalse(cfg.cpu_alert_open)
        self.assertIsNone(self.uc.health_notice())

    def test_high_temperature_alert_opens_and_auto_clears(self):
        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        self.settings.values["snmp_health_alert"] = "1"

        self.client.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            uptime_cs=100000,
            temperature_c=41,
            temperature_detail="Inlet: 35°C, CPU: 41°C",
        )
        cfg = self.uc.poll_device(1)
        self.assertEqual(cfg.temperature_c, 41)
        self.assertFalse(cfg.temp_alert_open)
        self.assertIsNone(self.uc.health_notice())

        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            uptime_cs=160000,
            temperature_c=74,
            temperature_detail="ASIC: 74°C",
        )
        cfg = self.uc.poll_device(1)
        self.assertTrue(cfg.temp_alert_open)
        notice = self.uc.health_notice()
        self.assertIsNotNone(notice)
        self.assertEqual(notice["severity"], "critical")
        self.assertIn("Temp 74°C", notice["detail"])

        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            uptime_cs=220000,
            temperature_c=52,
            temperature_detail="ASIC: 52°C",
        )
        cfg = self.uc.poll_device(1)
        self.assertFalse(cfg.temp_alert_open)
        self.assertIsNone(self.uc.health_notice())

    def test_device_threshold_temp_alert_flags(self):
        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        self.settings.values["snmp_health_alert"] = "1"

        # 1. Previously open alert clears when ASR 920 reports 53C peak with temp_alert=False
        self.client.next_snap = SnmpSnapshot(
            sys_name="asr920-01",
            uptime_cs=100000,
            temperature_c=74,
            temperature_detail="Temp: CPU: 74°C",
            temp_alert=True,
        )
        self.assertTrue(self.uc.poll_device(1).temp_alert_open)

        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="asr920-01",
            uptime_cs=160000,
            temperature_c=53,
            temperature_detail="Temp: CPU: 53°C, Temp: BOARD: 35°C, Temp: Outlet: 31°C, Temp: Inlet: 28°C",
            temp_alert=False,
        )
        cfg = self.uc.poll_device(1)
        self.assertFalse(cfg.temp_alert_open)

        # 2. Device-reported threshold breach below 70C (e.g. Inlet 62C >= 60C threshold) opens alert
        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="asr920-01",
            uptime_cs=220000,
            temperature_c=62,
            temperature_detail="Temp: Inlet: 62°C, Temp: CPU: 53°C",
            temp_alert=True,
        )
        cfg = self.uc.poll_device(1)
        self.assertTrue(cfg.temp_alert_open)

        # 3. High ASIC die temperature explicitly flagged temp_alert=False does NOT open alert
        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="asr920-01",
            uptime_cs=280000,
            temperature_c=80,
            temperature_detail="Temp: CYLON: 80°C",
            temp_alert=False,
        )
        cfg = self.uc.poll_device(1)
        self.assertFalse(cfg.temp_alert_open)

    def test_fleet_overview_shows_failed_polls_first_and_clears_recovered_devices(self):
        self.uc.record_poll_result(2, error="Timeout")
        summary = self.uc.fleet_overview()
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["unpolled"]["total"], 2)
        self.assertEqual(summary["unpolled"]["rows"], [
            {"id": 2, "name": "dist-sw-02", "ip": "10.252.0.11", "poll_failed": True},
            {"id": 1, "name": "core-sw-01", "ip": "10.252.0.10", "poll_failed": False},
        ])
        self.uc.record_poll_result(1, snapshot=SnmpSnapshot())
        summary = self.uc.fleet_overview()
        self.assertEqual((summary["failed"], summary["unpolled"]["total"]), (1, 1))
        self.uc.record_poll_result(2, snapshot=SnmpSnapshot())
        summary = self.uc.fleet_overview()
        self.assertEqual((summary["failed"], summary["unpolled"]["total"]), (0, 0))

    def test_fleet_overview_aggregates_psu_cpu_temp_and_ports(self):
        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        self.client.next_snap = SnmpSnapshot(
            sys_name="core-sw-01",
            model_name="ASR-920",
            uptime_cs=100000,
            port_count=24,
            ports_up=18,
            psu_total=2,
            psu_on=2,
            cpu_percent=22,
            temperature_c=45,
        )
        self.uc.poll_device(1)
        self.client.next_snap = SnmpSnapshot(
            sys_name="agg-rtr-02",
            model_name="S5720",
            uptime_cs=100000,
            port_count=48,
            ports_up=40,
            psu_total=2,
            psu_on=1,
            cpu_percent=88,
            temperature_c=74,
        )
        self.uc.poll_device(2)

        fleet = self.uc.fleet_overview(limit=5)
        self.assertEqual(fleet["polled"], 2)
        self.assertEqual(fleet["ok"], 2)
        self.assertEqual(fleet["psu_total"], 4)
        self.assertEqual(fleet["psu_on"], 3)
        self.assertEqual(fleet["psu_down"], 1)
        self.assertEqual(fleet["ports_total"], 72)
        self.assertEqual(fleet["ports_up"], 58)
        self.assertEqual(fleet["ports_down"], 14)
        self.assertEqual(fleet["max_temp_c"], 74)
        self.assertEqual(fleet["max_cpu_percent"], 88)
        self.assertEqual(fleet["psu_alert_devices"], 1)
        self.assertEqual(fleet["cpu_alert_devices"], 1)
        self.assertEqual(fleet["temp_alert_devices"], 1)
        self.assertEqual([r["device_id"] for r in fleet["hottest"]], [2, 1])
        self.assertEqual(fleet["busiest"][0]["device_id"], 2)

    def test_live_poll_preserves_inventory_status_and_evicts_live_cache(self):
        from unittest import mock
        import application.snmp.use_cases as snmp_uc_mod

        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        self.client.raise_err = RuntimeError("timeout")
        failed = self.uc.poll_device(1)
        self.assertEqual(failed.last_status, "FAILED")
        self.assertEqual(failed.last_error, "timeout")

        self.client.raise_err = None
        live = self.uc.live_device(1, fresh=False)
        self.assertEqual(live["port_count"], 2)
        after_cached = self.repo.get_device_snmp(1)
        self.assertEqual(after_cached.last_status, "FAILED")
        self.assertEqual(after_cached.last_error, "timeout")
        self.assertEqual((after_cached.port_count, after_cached.ports_up), (0, 0))

        self.uc.live_device(1, fresh=True)
        after_fresh = self.repo.get_device_snmp(1)
        self.assertEqual(after_fresh.last_status, "FAILED")
        self.assertEqual(after_fresh.last_error, "timeout")
        self.assertEqual((after_fresh.port_count, after_fresh.ports_up), (2, 1))

        # Third device forces eviction when LIVE_CACHE_MAX_ENTRIES is capped at 2
        self.devs.by_id[3] = Device(id=3, ip="10.252.0.12", device_type="cisco_ios", name="edge-sw-03")
        with mock.patch.object(snmp_uc_mod, "LIVE_CACHE_MAX_ENTRIES", 2):
            self.uc.live_device(1, fresh=True)
            self.uc.live_device(2, fresh=True)
            self.uc.live_device(3, fresh=True)
            self.assertLessEqual(len(self.uc._live_cache), 2)

    def test_live_cooldown_disable_cleanup_reset_and_profile_validation(self):
        p = self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})

        # validate_profile_id
        self.assertIsNone(self.uc.validate_profile_id(None))
        self.assertIsNone(self.uc.validate_profile_id("0"))
        self.assertEqual(self.uc.validate_profile_id(p.id).id, p.id)
        for bad in (999, -1, "abc"):
            with self.assertRaises(ValidationError):
                self.uc.validate_profile_id(bad)

        # Consecutive fresh=True calls honor LIVE_REFRESH_COOLDOWN_S
        r1 = self.uc.live_device(1, fresh=True)
        r2 = self.uc.live_device(1, fresh=True)
        self.assertFalse(r1["cached"])
        self.assertTrue(r2["cached"])
        self.assertEqual(len(self.client.live_calls), 1)

        # Alerts & reboot open, then cleared when SNMP disabled; CPU threshold re-evaluation; uptime reset
        self.client.next_snap = SnmpSnapshot(
            uptime_cs=500000, psu_total=2, psu_on=1, cpu_percent=75, temperature_c=74
        )
        self.uc.poll_device(1)
        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            uptime_cs=1000, psu_total=2, psu_on=1, cpu_percent=75, temperature_c=74
        )
        cfg = self.uc.poll_device(1)
        self.assertTrue(cfg.reboot_open)
        self.assertTrue(cfg.psu_alert_open)
        self.assertTrue(cfg.temp_alert_open)
        self.assertFalse(cfg.cpu_alert_open)

        self.settings.values["snmp_cpu_threshold"] = "70"
        self.assertEqual(self.uc.reevaluate_cpu_alerts(), 1)
        self.assertTrue(self.repo.get_device_snmp(1).cpu_alert_open)

        disabled = self.uc.update_device_snmp(1, {"enabled": False})
        self.assertFalse(disabled.psu_alert_open)
        self.assertFalse(disabled.cpu_alert_open)
        self.assertFalse(disabled.temp_alert_open)
        self.assertFalse(disabled.reboot_open)
        self.assertEqual(self.uc.open_health_alerts()["count"], 0)
        self.assertEqual(self.uc.open_reboots()["count"], 0)

        self.uc.reset_device_snapshot(1)
        reset_cfg = self.repo.get_device_snmp(1)
        self.assertFalse(reset_cfg.enabled)
        self.assertIsNone(reset_cfg.uptime_cs)
        self.assertIsNone(reset_cfg.reboot_detected_at)

    def test_replacement_forgets_old_hardware_but_keeps_polling_settings(self):
        profile = self.uc.create_profile({"name": "office", "community": "test"})
        self.uc.update_device_snmp(1, {"enabled": True, "profile_id": profile.id,
                                      "community_override": "custom", "port_override": 1161})
        self.uc.live_device(1)
        snap = SnmpSnapshot(model_name="old", serial_number="abc", os_version="v1", port_count=48,
                            uptime_cs=500000, psu_total=2, psu_on=1, temperature_c=88, cpu_percent=99)
        old = self.uc.record_poll_result(1, snap)
        self.assertTrue(old.has_health_alert)
        old_ip = self.devs.by_id[1].ip
        self.devs.by_id[1].ip = "10.252.0.42"
        cfg = self.uc.reset_device_snapshot(1)
        self.assertEqual((cfg.profile_id, cfg.community_override, cfg.port_override), (profile.id, "enc:custom", 1161))
        self.assertEqual((cfg.last_poll_at, cfg.last_status, cfg.uptime_cs), (None, "", None))
        self.assertEqual((cfg.model_name, cfg.serial_number, cfg.os_version, cfg.port_count), ("", "", "", 0))
        self.assertFalse(cfg.has_health_alert)
        self.assertFalse(self.uc.live_device(1)["cached"])
        with self.assertRaises(Conflict):
            self.uc.record_poll_result(1, snap, expected_ip=old_ip)
        self.assertEqual(self.uc.open_health_alerts()["count"], 0)

    def test_stale_bogus_non_psu_snapshot_clears_even_when_alert_was_open(self):
        # Simulates pre-fix DB row containing SFPs & 10GE line cards with psu_alert_open=True and fru_inventory_read=False
        self.uc.record_poll_result(
            1,
            SnmpSnapshot(
                psu_total=28,
                psu_on=27,
                psu_detail="Multirate 10GBASE-SR · SMF: ON, 1000BASE-LX/LH SFP transceiver: DOWN, ASR 9000 8-port 10GE Module: ON",
            ),
        )
        self.assertTrue(self.repo.get_device_snmp(1).psu_alert_open)
        cleaned = self.uc.record_poll_result(1, SnmpSnapshot(fru_inventory_read=False, cpu_percent=6))
        self.assertEqual((cleaned.psu_total, cleaned.psu_on, cleaned.psu_detail, cleaned.psu_alert_open), (0, 0, "", False))

    def test_snmpv3_profiles_device_overrides_and_validation(self):
        # RFC 3414 requires >= 8 character passphrases
        with self.assertRaises(ValidationError):
            self.uc.create_profile({
                "name": "Bad-V3", "version": "v3", "sec_level": "authPriv",
                "username": "u1", "auth_password": "short", "priv_password": "ValidPassword123",
            })

        p_v3 = self.uc.create_profile({
            "name": "Core-V3",
            "version": "v3",
            "sec_level": "authPriv",
            "username": "bdren-v3",
            "auth_protocol": "SHA-256",
            "auth_password": "AuthPassword#1",
            "priv_protocol": "AES-256",
            "priv_password": "PrivPassword#1",
            "context_name": "admin",
            "is_default": True,
        })
        self.assertEqual(p_v3.version, "v3")
        self.assertEqual(p_v3.community, "")
        self.assertEqual(p_v3.auth_password, "enc:AuthPassword#1")
        self.assertEqual(p_v3.priv_password, "enc:PrivPassword#1")

        # Editing v3 profile without resending passwords preserves encrypted secrets
        p_v3_edit = self.uc.update_profile(p_v3.id, {"name": "Core-V3", "version": "v3", "notes": "Updated"})
        self.assertEqual(p_v3_edit.auth_password, "enc:AuthPassword#1")
        self.assertEqual(p_v3_edit.priv_password, "enc:PrivPassword#1")

        targets = dict(self.uc.due_targets())
        self.assertEqual(targets[1].version, "v3")
        self.assertEqual(targets[1].sec_level, "authPriv")
        self.assertEqual(targets[1].username, "bdren-v3")
        self.assertEqual(targets[1].auth_protocol, "SHA-256")
        self.assertEqual(targets[1].auth_password, "AuthPassword#1")
        self.assertEqual(targets[1].priv_protocol, "AES-256")
        self.assertEqual(targets[1].priv_password, "PrivPassword#1")
        self.assertEqual(targets[1].context_name, "admin")

        # Per-device SNMPv3 override + preservation across hardware serial replacement
        self.uc.update_device_snmp(1, {
            "enabled": True,
            "version_override": "v3",
            "sec_level_override": "authNoPriv",
            "username_override": "dev1-v3",
            "auth_protocol_override": "SHA-512",
            "auth_password_override": "DevAuthPass#99",
            "port_override": 1161,
        })
        targets = dict(self.uc.due_targets())
        self.assertEqual((targets[1].version, targets[1].sec_level, targets[1].username, targets[1].port), ("v3", "authNoPriv", "dev1-v3", 1161))
        self.assertEqual(targets[1].auth_password, "DevAuthPass#99")
        self.assertEqual(targets[1].priv_password, "")

        # Serial replacement keeps v3 device override intact
        self.uc.record_poll_result(1, SnmpSnapshot(serial_number="OLD-SN-1"))
        after_rep = self.uc.record_poll_result(1, SnmpSnapshot(serial_number="NEW-SN-2"))
        self.assertEqual(after_rep.version_override, "v3")
        self.assertEqual(after_rep.auth_password_override, "enc:DevAuthPass#99")

        # Switching override mode back to "inherit" clears credential override while keeping port_override
        self.uc.update_device_snmp(1, {"enabled": True, "version_override": "inherit", "port_override": 1161})
        targets = dict(self.uc.due_targets())
        self.assertEqual((targets[1].username, targets[1].port), ("bdren-v3", 1161))

    def test_modular_slot_health_alerts_open_and_auto_clear(self):
        self.uc.create_profile({"name": "Default-RO", "community": "def-comm", "is_default": True})
        self.settings.values["snmp_health_alert"] = "1"

        # CU-DIST-R1: 4/4 slots OK (2x A9K-RSP440-TR + 2x A9K-2T20GE-L), no PSU data
        self.client.next_snap = SnmpSnapshot(
            sys_name="CU-DIST-R1",
            model_name="ASR-9006-DC",
            uptime_cs=271000000,
            slot_total=4,
            slot_on=4,
            slot_detail="0/RSP0/CPU0 · A9K-RSP440-TR: OK, 0/RSP1/CPU0 · A9K-RSP440-TR: OK, 0/0/CPU0 · A9K-2T20GE-L: OK, 0/1/CPU0 · A9K-2T20GE-L: OK",
            cpu_percent=2,
        )
        cfg = self.uc.poll_device(1)
        self.assertEqual((cfg.slot_total, cfg.slot_on, cfg.slot_down, cfg.slot_alert_open), (4, 4, 0, False))
        self.assertIsNone(self.uc.health_notice())

        # Line card 0/1/CPU0 crashes -> critical hardware health alert
        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="CU-DIST-R1",
            model_name="ASR-9006-DC",
            uptime_cs=271060000,
            slot_total=4,
            slot_on=3,
            slot_detail="0/RSP0/CPU0 · A9K-RSP440-TR: OK, 0/RSP1/CPU0 · A9K-RSP440-TR: OK, 0/0/CPU0 · A9K-2T20GE-L: OK, 0/1/CPU0 · A9K-2T20GE-L: DOWN",
            cpu_percent=3,
        )
        cfg = self.uc.poll_device(1)
        self.assertTrue(cfg.slot_alert_open)
        self.assertEqual(cfg.slot_down, 1)
        notice = self.uc.health_notice()
        self.assertIsNotNone(notice)
        self.assertEqual(notice["severity"], "critical")
        self.assertIn("Slots 3/4 OK", notice["detail"])

        # Card recovers -> alert auto-clears
        self.clock.advance(600)
        self.client.next_snap = SnmpSnapshot(
            sys_name="CU-DIST-R1",
            uptime_cs=271120000,
            slot_total=4,
            slot_on=4,
            slot_detail="0/RSP0/CPU0 · A9K-RSP440-TR: OK, 0/RSP1/CPU0 · A9K-RSP440-TR: OK, 0/0/CPU0 · A9K-2T20GE-L: OK, 0/1/CPU0 · A9K-2T20GE-L: OK",
            cpu_percent=2,
        )
        cfg = self.uc.poll_device(1)
        self.assertFalse(cfg.slot_alert_open)
        self.assertIsNone(self.uc.health_notice())


if __name__ == "__main__":
    unittest.main()
