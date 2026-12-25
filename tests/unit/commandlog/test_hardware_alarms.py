"""Hardware alarms read from the devices' syslog (domain/commandlog/hardware_alarms.py): no database."""
import unittest

from domain.commandlog import hardware_alarms as hw


def p(message):
    a = hw.parse(message)
    return (a["kind"], a["part"], a["state"]) if a else None


class CiscoTests(unittest.TestCase):
    def test_pem_fail_and_ok(self):
        self.assertEqual(p("<185>12: R1: *Dec  1 10:00:01.123 BST: %IOSXE_PEM-3-PEMFAIL: The PEM in slot P0 is "
                           "switched off or encountering a failure condition."), ("power", "P0", "raise"))
        self.assertEqual(p("<190>13: R1: *Dec  1 10:05:01.123 BST: %IOSXE_PEM-6-PEMOK: The PEM in slot P0 is "
                           "functioning properly"), ("power", "P0", "clear"))

    def test_catalyst_power_supply(self):
        self.assertEqual(p("%C6KPWR-SP-4-PSFAIL: power supply 1 output failed."), ("power", "1", "raise"))
        self.assertEqual(p("%C6KPWR-SP-4-PSOK: power supply 1 turned on."), ("power", "1", "clear"))

    def test_cpu_threshold(self):
        self.assertEqual(p("<185>%SYS-1-CPURISINGTHRESHOLD: Threshold: Total CPU Utilization(Total/Intr): 91%/2%, "
                           "Top 3 processes(Pid/Util): 85/40%"), ("cpu", "", "raise"))
        self.assertEqual(p("%SYS-1-CPUFALLINGTHRESHOLD: Threshold: Total CPU Utilization(Total/Intr) 40%/1%."),
                         ("cpu", "", "clear"))

    def test_fan_and_temperature(self):
        self.assertEqual(p("%PLATFORM_ENV-1-FAN: Fan 2 failure detected"), ("fan", "2", "raise"))
        self.assertEqual(p("%ENVMON-3-TEMP_CRITICAL: Temperature has reached critical level"),
                         ("temperature", "", "raise"))
        self.assertEqual(p("%ENVMON-6-TEMP_NORMAL: Temperature is back to normal"), ("temperature", "", "clear"))


class HuaweiTests(unittest.TestCase):
    def test_power_removed_and_inserted(self):
        raised = ('<185>Dec  1 2026 10:00:00 CORE-SW DEVM/1/hwPowerRemove_active(l)[1]:The power module was removed. '
                  '(EntityPhysicalIndex=67125260, EntPhysicalName="PWR1", EntityTrapFaultID=136448)')
        cleared = ('<189>Dec  1 2026 10:09:00 CORE-SW DEVM/1/hwPowerRemove_clear(l)[2]:The power module was '
                   'inserted. (EntityPhysicalIndex=67125260, EntPhysicalName="PWR1", EntityTrapFaultID=136448)')
        self.assertEqual(p(raised), ("power", "PWR1", "raise"))
        self.assertEqual(p(cleared), ("power", "PWR1", "clear"))
        self.assertTrue(hw.parse(raised)["text"].startswith("DEVM/1/hwPowerRemove_active"))   # no date or host

    def test_cpu_rising_alarm_with_a_restore_field(self):
        self.assertEqual(p("SYSTEM/2/hwCPUUtilizationRisingAlarm_active(l): The CPU usage exceeded the pre-set "
                           "overload threshold. (TrapSeverity=4, CpuUsage=93, RestoreThreshold=75)"),
                         ("cpu", "", "raise"))


class JuniperTests(unittest.TestCase):
    def test_pem_offline(self):
        self.assertEqual(p("Dec  1 10:00:00 mx1 chassisd[1880]: CHASSISD_FRU_OFFLINE_NOTICE: Taking PEM 0 offline: "
                           "Removal"), ("power", "0", "raise"))


class NotAnAlarmTests(unittest.TestCase):
    def test_commands_and_logins_are_never_alarms(self):
        self.assertIsNone(hw.parse('SHELL/5/CMDRECORD:Recorded command information. (User=ali, '
                                   'Command="display power", Result=Success)'))
        self.assertIsNone(hw.parse("%PARSER-5-CFGLOG_LOGGEDCMD: User:ali  logged command:power redundancy-mode "
                                   "combined"))
        self.assertIsNone(hw.parse("%HA_EM-5-LOG: VAULT-CLI-LOG: user=ali cmd=show environment fan"))
        self.assertIsNone(hw.parse("UI_CMDLINE_READ_LINE: User 'ali', command 'show chassis fan '"))

    def test_poe_and_information_are_ignored(self):
        self.assertIsNone(hw.parse("%ILPOWER-5-POWER_GRANTED: Interface Gi1/0/5:Power granted"))
        self.assertIsNone(hw.parse("%ILPOWER-5-IEEE_DISCONNECT: Interface Gi1/0/5: PD removed"))
        self.assertIsNone(hw.parse("Fan 1 speed set to 4200 RPM"))
        self.assertIsNone(hw.parse("%LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down"))
        self.assertIsNone(hw.parse(""))

    def test_changed_to_reads_the_new_state(self):
        self.assertEqual(p("Fan 1 status changed from OK to Failed"), ("fan", "1", "raise"))
        self.assertEqual(p("Fan 1 status changed from Failed to OK"), ("fan", "1", "clear"))
        self.assertEqual(p("Power supply 1 status changed from Not OK to OK"), ("power", "1", "clear"))
        self.assertEqual(p("Fan 1 state changed from Not Present to Normal"), ("fan", "1", "clear"))
        self.assertEqual(p("Power supply 2 is not OK"), ("power", "2", "raise"))
        self.assertEqual(p("Power supply 1 failed: power budget set to 370W"), ("power", "1", "raise"))
        self.assertEqual(p("Power supply 1 failure: failed to set voltage to normal"), ("power", "1", "raise"))
        self.assertEqual(p("Power supply 1 failed to recover"), ("power", "1", "raise"))
        self.assertEqual(p("PSU 1 inserted, power input lost"), ("power", "1", "raise"))

    def test_hostname_and_certificates_are_not_misread(self):
        self.assertIsNone(hw.parse("<189>Nov 24 11:19:00 CORE-TEMP-01 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down"))
        self.assertIsNone(hw.parse("<187>Nov 24 11:19:00 R1 %PKI-3-CERT: Failed to load PEM certificate"))
        self.assertEqual(p("<185>Nov 24 11:19:00 SW-PSU1 %C6KPWR-SP-4-PSFAIL: power supply 2 output failed."),
                         ("power", "2", "raise"))

    def test_link_flaps_and_negated_recovery(self):
        self.assertIsNone(hw.parse("<189>Dec 18 10:00:00 rtr %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1 (PSU-FEED-TEMP), changed state to down"))
        self.assertIsNone(hw.parse("<189>Dec 18 10:00:00 sw %%01IFNET/4/LINK_STATE(l): Interface GE0/0/1 (FAN_UPLINK) turned DOWN"))
        self.assertEqual(p("Power supply 1: unable to recover from voltage fault"), ("power", "1", "raise"))
        self.assertEqual(p("System temperature sensor: cannot clear alarm"), ("temperature", "", "raise"))

    def test_threshold_params_changed_to_fallback_and_noise_filters(self):
        self.assertEqual(
            p("hwCPUUtilizationRisingAlarm (Current=92%, OverloadThreshold=80%, RestoreThreshold=70%)"),
            ("cpu", "", "raise"),
        )
        self.assertEqual(
            p("Power supply 1 failed, power redundancy changed to non-redundant"),
            ("power", "1", "raise"),
        )
        self.assertIsNone(hw.parse("Failed to remove temp file /var/tmp/x"))
        self.assertIsNone(hw.parse("%SFF8472-4-THRESHOLD_VIOLATION: Te1/1/1 DOM high temperature"))


class OpticalTests(unittest.TestCase):
    def test_cisco_reports_direction_port_and_device_threshold(self):
        text = "%SFF8472-3-THRESHOLD_VIOLATION: Gi1/0/1: Rx power high warning; Operating value: -2.7 dBm, Threshold value: -3.0 dBm."
        self.assertEqual(p(text), ("optical", "Gi1/0/1 RX high", "raise"))
        self.assertIn("Threshold value: -3.0 dBm", hw.parse(text)["text"])
        self.assertEqual(p("%SFF8472-3-THRESHOLD_VIOLATION: Te1/1: Tx power high alarm; Operating value: 2.1 dBm, Threshold value: 1.0 dBm."),
                         ("optical", "Te1/1 TX high", "raise"))
        self.assertEqual(p("%SFF8472-3-THRESHOLD_CLEAR: Gi1/0/1: Rx power high warning"),
                         ("optical", "Gi1/0/1 RX high", "clear"))

    def test_huawei_reports_power_condition_without_guessing_direction(self):
        event = 'ENTITYTRAP/3/OPTICALINVALID: OID Optical Module is invalid.(PhysicalName="GigabitEthernet2/0/3", EntityTrapFaultID=136195)'
        self.assertEqual(p(event), ("optical", "GigabitEthernet2/0/3 high", "raise"))
        self.assertIsNone(p(event.replace("136195", "999999")))

    def test_no_alarm_from_generic_or_non_power_messages(self):
        for event in ("Gi1/0/1 RX -3.0 dBm", "%LINK-3-UPDOWN: Gi1/0/1 changed state to down",
                      "%SFF8472-3-THRESHOLD_VIOLATION: Gi1/0/1: Temperature high alarm",
                      "CMDRECORD %SFF8472-3-THRESHOLD_VIOLATION: Gi1/0/1: Rx power high warning"):
            self.assertIsNone(p(event))

    def test_optical_notices_do_not_ring(self):
        rows = [{"kind": "optical", "part": "Gi1/0/1 RX high", "device_ip": "192.0.2.1", "name": "edge"}]
        self.assertEqual(hw.ringing(rows), [])
        notice = hw.notices(rows)[0]
        self.assertEqual(notice["key"], "hardware-optical")
        self.assertIn("Gi1/0/1 RX high", notice["detail"])


class RingingTests(unittest.TestCase):
    def test_only_unsilenced_power_fan_temperature(self):
        rows = [{"kind": "power"}, {"kind": "cpu"}, {"kind": "fan", "silenced": True}, {"kind": "temperature"}]
        self.assertEqual([r["kind"] for r in hw.ringing(rows)], ["power", "temperature"])


class NoticeTests(unittest.TestCase):
    def test_one_card_per_kind(self):
        alarms = [{"kind": "cpu", "part": "", "device_ip": "10.0.0.9", "name": ""},
                  {"kind": "power", "part": "PWR1", "device_ip": "10.0.0.1", "name": "core-sw"},
                  {"kind": "power", "part": "P0", "device_ip": "10.0.0.2", "name": "edge-r1"}]
        cards = hw.notices(alarms)
        self.assertEqual([c["key"] for c in cards], ["hardware-power", "hardware-cpu"])
        self.assertEqual(cards[0]["title"], "Power supply fault on 2 devices")
        self.assertEqual(cards[0]["detail"], "core-sw (PWR1), edge-r1 (P0)")
        self.assertEqual((cards[0]["severity"], cards[1]["severity"]), ("critical", "warning"))
        self.assertEqual(cards[1]["detail"], "10.0.0.9")
        self.assertEqual(hw.notices([]), [])

    def test_label(self):
        self.assertEqual(hw.label("power", "P0"), "Power supply P0")
        self.assertEqual(hw.label("cpu", ""), "CPU")


if __name__ == "__main__":
    unittest.main()
