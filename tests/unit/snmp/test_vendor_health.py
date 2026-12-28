"""Exercise the inventory poll with synthetic SNMP replies and no network access."""
import unittest
from unittest.mock import Mock

from domain.snmp import mib
from domain.snmp.entities import SnmpTarget
from infrastructure.snmp.client import UdpSnmpClient


def inventory(enterprise, tables, scalars=None):
    client = UdpSnmpClient()
    client._resolve_pinned = lambda host: host
    client._open_socket = lambda *args: (Mock(), None)
    client._get = lambda *args: {mib.OID_SYS_OBJECT_ID: f"1.3.6.1.4.1.{enterprise}.1"}
    client._safe_walk = lambda *args: tables.get(args[-1], {})
    client._safe_get = lambda *args: {oid: scalars[oid] for oid in args[-1] if scalars and oid in scalars}
    return client.poll_inventory(SnmpTarget(ip=f"192.0.2.{enterprise % 250 + 1}", port=161))


class VendorHealthTests(unittest.TestCase):
    def test_standard_mibs_and_incomplete_port_walk(self):
        tables = {
            mib.OID_ENT_PHYSICAL_CLASS: {"1": 6, "2": 6, "3": 8},
            mib.OID_ENT_STATE_OPER: {"1": 3, "2": 2},
            mib.OID_ENT_SENSOR_TYPE: {"3": 8}, mib.OID_ENT_SENSOR_SCALE: {"3": 9},
            mib.OID_ENT_SENSOR_PREC: {"3": 1}, mib.OID_ENT_SENSOR_VAL: {"3": 425},
            mib.OID_ENT_SENSOR_STATUS: {"3": 1}, mib.OID_HR_CPU_LOAD: {"1": 10, "2": 20},
            mib.OID_IF_TYPE: {"1": 6, "2": 6, "3": 6, "4": 6},
            mib.OID_IF_OPER_STATUS: {"1": 1, "2": 2, "3": 2},
            mib.OID_IF_ADMIN_STATUS: {"1": 1, "2": 1, "3": 2},
        }
        for pen, family in [(37950, "vsol"), (30065, "arista"), (11863, "tplink"), (25506, "hpe"),
                            (9, "cisco"), (2011, "huawei"), (2636, "juniper"), (14988, "mikrotik"),
                            (12356, "fortinet"), (3320, "bdcom"), (6027, "dell")]:
            with self.subTest(family=family):
                self.assertEqual(mib.vendor_from_sysoid(f".1.3.6.1.4.1.{pen}"), family)
                snap = inventory(pen, tables)
                self.assertEqual((snap.psu_total, snap.psu_on), (2, 1))
                self.assertEqual((snap.temperature_c, snap.cpu_percent), (42, 15))
                self.assertEqual((snap.port_count, snap.ports_up, snap.ports_other), (4, 1, 2))

    def test_xr_standby_missing_cpu_row_and_explicit_fault(self):
        tables = {
            mib.OID_ENT_PHYSICAL_CLASS: {"1": 9, "2": 9, "11": 3},
            mib.OID_ENT_PHYSICAL_NAME: {"1": "module 0/RSP0/CPU0", "2": "module 0/RSP1/CPU0"},
            mib.OID_ENT_PHYSICAL_MODEL: {"1": "A9K-RSP440-TR", "2": "A9K-RSP440-TR", "11": "ASR-9006-DC"},
            mib.OID_ENT_STATE_STANDBY: {"1": 4, "2": 2},
            mib.OID_CISCO_MODULE_OPER: {"1": 2},
            mib.OID_CISCO_CPU_PHYS_IDX: {"1": 1},
        }
        for state, expected, counts in [(None, "UNKNOWN", (1, 1)), (2, "OK", (2, 2)),
                                        (7, "DOWN", (2, 1)), (19, "POWER WARNING", (1, 1)),
                                        (20, "POWER CRITICAL", (1, 1)),
                                        (21, "SYNCING", (1, 1))]:
            with self.subTest(state=state):
                if state:
                    tables[mib.OID_CISCO_MODULE_OPER]["2"] = state
                snap = inventory(9, tables)
                self.assertEqual((snap.slot_total, snap.slot_on), counts)
                self.assertIn("0/RSP1/CPU0 (Standby) · A9K-RSP440-TR: " + expected, snap.slot_detail)

    def test_huawei_roles_require_the_standby_column(self):
        tables = {
            mib.OID_ENT_PHYSICAL_CLASS: {"1": 9, "2": 9},
            mib.OID_ENT_PHYSICAL_NAME: {"1": "MPU 0/7", "2": "MPU 0/8"},
            mib.OID_HW_ENT_OPER_STATUS: {"1": 15, "2": 16},
        }
        self.assertEqual(inventory(2011, tables).slot_detail, "MPU 0/7: OK, MPU 0/8: OK")
        tables["1.3.6.1.4.1.2011.5.25.31.1.1.1.1.3"] = {"1": 4, "2": 2}
        self.assertEqual(inventory(2011, tables).slot_detail,
                         "MPU 0/7 (Active): OK, MPU 0/8 (Standby): OK")

    def test_juniper_ready_is_not_a_failure_or_a_success(self):
        snap = inventory(2636, {mib.OID_JNX_OP_STATE: {"9.1": 2, "9.2": 3, "2.1": 3, "2.2": 6},
                                mib.OID_JNX_OP_CPU: {"9.1": 0}})
        self.assertEqual((snap.slot_total, snap.slot_on), (1, 1))
        self.assertIn("RE-9.2: READY", snap.slot_detail)
        self.assertEqual((snap.psu_total, snap.psu_on), (1, 0))
        self.assertIsNone(snap.cpu_percent)

    def test_mikrotik_uses_units_and_skips_voltage(self):
        snap = inventory(14988, {
            mib.OID_MT_GAUGE_NAME: {"1": "psu1-voltage", "2": "psu2", "3": "psu3-state", "4": "cpu-temp"},
            mib.OID_MT_GAUGE_VAL: {"1": 0, "2": 1, "3": 1, "4": 72},
            mib.OID_MT_GAUGE_TYPE: {"2": 3, "3": 6, "4": 2},
        })
        self.assertEqual(snap.psu_detail, "psu3-state: ON")
        self.assertIsNone(snap.temperature_c)

    def test_fortigate_alarm_is_not_an_on_indicator(self):
        snap = inventory(12356, {
            mib.OID_FG_SENSOR_NAME: {str(i): f"PS{i}" for i in range(1, 5)},
            mib.OID_FG_SENSOR_ALARM: {"1": 0, "2": 0, "3": 0, "4": 1},
            mib.OID_FG_SENSOR_VAL: {"1": "Failed", "2": "OK", "3": "Not Present", "4": "OK"},
        })
        self.assertEqual(snap.psu_detail, "PS1: DOWN, PS2: ON, PS4: DOWN")

    def test_bdcom_other_is_indeterminate(self):
        snap = inventory(3320, {}, {mib.OID_BDCOM_PSU_STATUS: 4})
        self.assertEqual((snap.psu_total, snap.psu_on, snap.psu_detail), (0, 0, "PSU: UNKNOWN"))

    def test_vsol_uses_hardware_evidence_without_inventing_power(self):
        tables = {mib.OID_ENT_PHYSICAL_CLASS: {"1": 6, "2": 6},
                  mib.OID_ENT_PHYSICAL_MODEL: {"1": "AC-1"},
                  mib.OID_ENT_PHYSICAL_NAME: {"1": "PSU 1", "2": "Empty"}}
        snap = inventory(37950, tables)
        self.assertEqual((snap.psu_total, snap.psu_on, snap.psu_detail), (0, 0, "PSU 1: PRESENT"))
        tables[mib.OID_ENT_STATE_OPER] = {"1": 2}
        self.assertEqual(inventory(37950, tables).psu_detail, "PSU 1: DOWN")

    def test_fault_and_missing_telemetry_are_distinct(self):
        tables = {mib.OID_ENT_PHYSICAL_CLASS: {"1": 9, "2": 9},
                  mib.OID_ENT_PHYSICAL_NAME: {"1": "0/RSP0/CPU0", "2": "0/RSP1/CPU0"},
                  mib.OID_CISCO_MODULE_OPER: {"1": 21, "2": 5}}
        snap = inventory(9, tables)
        self.assertEqual((snap.slot_total, snap.slot_on), (0, 0))
        self.assertIn("SYNCING", snap.slot_detail)
        self.assertIn("BOOT", snap.slot_detail)
        self.assertIsNone(mib.parse_cpu_percent(["NaN", "inf", "100.3%", "-0.2"]))

    def test_dell_networking_chassis(self):
        snap = inventory(6027, {"1.3.6.1.4.1.6027.3.26.1.4.4.1.5": {"1": 28},
                                "1.3.6.1.4.1.6027.3.26.1.4.6.1.4": {"1": 1, "2": 2, "3": 3}})
        self.assertEqual(snap.cpu_percent, 28)
        self.assertEqual(snap.psu_detail, "PSU-1: ON, PSU-2: DOWN")
