"""Power supply rules (domain/monitoring/power.py): reading each vendor's SNMP table, the single-PSU rule,
a lost supply, and the SNMP settings form. No network, no database."""
import unittest

from domain.monitoring import power as p


def walk(base, rows):
    return {f"{base}.{index}": value for index, value in rows.items()}


class CiscoEnvmonTests(unittest.TestCase):
    def test_one_failed_of_two_is_a_fault(self):
        w = {**walk(p.CISCO_ENVMON_DESCR, {"1003": "Sw1, PS1 Normal", "1004": "Sw1, PS2 Faulty"}),
             **walk(p.CISCO_ENVMON_STATE, {"1003": 1, "1004": 6})}
        s = p.summarize(p.cisco_envmon(w))
        self.assertEqual((s["status"], s["ok"], s["fault"], s["total"]), ("fault", 1, 1, 2))

    def test_both_normal(self):
        w = {**walk(p.CISCO_ENVMON_DESCR, {"1": "PS1", "2": "PS2"}), **walk(p.CISCO_ENVMON_STATE, {"1": 1, "2": 1})}
        self.assertEqual(p.summarize(p.cisco_envmon(w))["status"], "ok")

    def test_empty_slot_is_absent_not_fault(self):
        w = {**walk(p.CISCO_ENVMON_DESCR, {"1": "PS1", "2": "PS2"}), **walk(p.CISCO_ENVMON_STATE, {"1": 1, "2": 5})}
        s = p.summarize(p.cisco_envmon(w))
        self.assertEqual((s["status"], s["absent"], s["total"]), ("single", 1, 1))


class EntityBasedTests(unittest.TestCase):
    def entity(self):
        # index 10 and 11 are power supplies, 20 is a fan
        return {**walk(p.ENT_CLASS, {"10": 6, "11": 6, "20": 7}),
                **walk(p.ENT_NAME, {"10": "PWR1", "11": "PWR2", "20": "FAN1"})}

    def test_cisco_fru_only_on_is_ok(self):
        w = {**self.entity(), **walk(p.CISCO_FRU_POWER, {"10": 2, "11": 8, "20": 2})}
        psus = p.cisco_fru(w)
        self.assertEqual(psus, [{"name": "PWR1", "state": "ok"}, {"name": "PWR2", "state": "fault"}])

    def test_huawei_enabled_and_offline(self):
        w = {**self.entity(), **walk(p.HW_OPER, {"10": 3, "11": 4})}
        self.assertEqual(p.summarize(p.huawei(w))["status"], "fault")

    def test_entity_state_without_power_rows_finds_nothing(self):
        w = {**walk(p.ENT_CLASS, {"20": 7}), **walk(p.ENT_STATE_OPER, {"20": 3})}
        self.assertEqual(p.entity_state(w), [])


class JuniperTests(unittest.TestCase):
    def test_keeps_only_power_rows(self):
        w = {**walk(p.JNX_DESCR, {"2.1.0.0": "PEM 0", "2.2.0.0": "PEM 1", "4.1.1.0": "Fan Tray 0 Fan 1"}),
             **walk(p.JNX_STATE, {"2.1.0.0": 2, "2.2.0.0": 6, "4.1.1.0": 2})}
        psus = p.juniper(w)
        self.assertEqual([x["name"] for x in psus], ["PEM 0", "PEM 1"])
        self.assertEqual(p.summarize(psus)["status"], "fault")


class FortinetTests(unittest.TestCase):
    def test_any_sensor_alarm_fails_that_supply(self):
        w = {**walk(p.FGT_SENSOR_NAME, {"1": "PS1 Status", "2": "PS1 VIN", "3": "PS2 Status", "4": "CPU Temp"}),
             **walk(p.FGT_SENSOR_ALARM, {"1": 0, "2": 1, "3": 0, "4": 1})}
        psus = p.fortinet(w)
        self.assertEqual(psus, [{"name": "PS1", "state": "fault"}, {"name": "PS2", "state": "ok"}])


class RedundancyTests(unittest.TestCase):
    def test_single_supply_is_not_monitored(self):
        self.assertEqual(p.summarize([{"name": "PSU", "state": "ok"}])["status"], "single")
        self.assertEqual(p.summarize([{"name": "PSU", "state": "fault"}])["status"], "single")

    def test_a_dual_device_that_loses_a_supply_is_a_fault(self):
        first, expected = p.with_history(p.summarize([{"name": "A", "state": "ok"}, {"name": "B", "state": "ok"}]), 0)
        self.assertEqual((first["status"], expected), ("ok", 2))
        later, expected = p.with_history(p.summarize([{"name": "A", "state": "ok"}]), expected)
        self.assertEqual((later["status"], later["missing"], expected), ("fault", 1, 2))

    def test_a_single_supply_device_stays_single(self):
        s, expected = p.with_history(p.summarize([{"name": "A", "state": "ok"}]), 0)
        self.assertEqual((s["status"], expected), ("single", 1))

    def test_vendor_order_falls_back_to_entity_state(self):
        def fake_walk(source):
            if source.key == "entity-state":
                return {**walk(p.ENT_CLASS, {"1": 6, "2": 6}), **walk(p.ENT_STATE_OPER, {"1": 3, "2": 3})}
            return {}
        summary, key = p.read_power("cisco_ios", fake_walk)
        self.assertEqual((summary["status"], key), ("ok", "entity-state"))


class SettingsTests(unittest.TestCase):
    def test_v3_needs_user_and_long_passwords(self):
        with self.assertRaises(p.SettingsError):
            p.clean_settings({"snmp_on": "1", "snmp_version": "3", "snmp_user": "vault", "snmp_auth_pass": "short",
                              "snmp_priv_pass": "longenough"}, {})

    def test_empty_secret_keeps_the_stored_one(self):
        out = p.clean_settings({"snmp_on": "1", "snmp_version": "2c", "snmp_community": ""},
                               {"snmp_community": "s3cret"})
        self.assertEqual(out["snmp_community"], "s3cret")

    def test_v3_privacy_none_needs_one_password(self):
        out = p.clean_settings({"snmp_on": "1", "snmp_version": "3", "snmp_user": "vault", "snmp_auth_pass": "longenough",
                                "snmp_priv_proto": "NONE"}, {"snmp_priv_pass": "old-saved"})
        self.assertEqual((out["snmp_priv_proto"], out["snmp_priv_pass"]), ("NONE", ""))

    def test_v3_with_privacy_still_needs_its_password(self):
        with self.assertRaises(p.SettingsError):
            p.clean_settings({"snmp_on": "1", "snmp_version": "3", "snmp_user": "vault",
                              "snmp_auth_pass": "longenough", "snmp_priv_proto": "AES"}, {})

    def test_interval_limits(self):
        with self.assertRaises(p.SettingsError):
            p.clean_settings({"snmp_interval": "1"}, {})


if __name__ == "__main__":
    unittest.main()
