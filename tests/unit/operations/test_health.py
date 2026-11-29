import unittest
from datetime import datetime

from domain.devices.command_policy import command_problem
from domain.operations import health
from domain.operations.commands import check_targets, parse_commands
from domain.shared.errors import ValidationError

IOS_CPU = "CPU utilization for five seconds: 12%/1%; one minute: 9%; five minutes: 7%"
NXOS = "CPU states  :   3.50% user,   2.00% kernel,   94.50% idle"
JUNOS = "Routing Engine status:\n  CPU utilization:\n    User   2 percent\n    Idle   95 percent"
HUAWEI_CPU = "CPU Usage Stat. Cycle: 60 (Second)\nCPU Usage            : 9% Max: 99%"
COMWARE = "Slot 1 CPU 0 CPU usage:\n       5% in last 5 seconds\n       4% in last 1 minute"
MIKROTIK = "uptime: 3d\n  cpu-load: 37%\n  free-memory: 100MiB"
FORTI = "CPU states: 0% user 0% system 0% nice 99% idle 0% iowait"
ARISTA = "%Cpu(s):  3.1 us,  1.0 sy,  0.0 ni, 95.0 id,  0.0 wa"

IOS_POWER = """SW  PID                 Serial#     Status           Sys Pwr  PoE Pwr  Watts
--  ------------------  ----------  ---------------  -------  -------  -----
1A  PWR-C1-350WAC       DCB1234     OK               Good     n/a      350
1B  Not Present"""
HUAWEI_POWER = """PowerID  Online  Mode   State      Current(A)  Voltage(V)  RealPwr(W)
PWR1     Present AC     Supply     1.2         12.1        14.5
PWR2     Present AC     NotSupply  0.0         0.0         0.0"""
JUNOS_PEM = "Class Item                           Status     Measurement\nPower PEM 0                        OK\n      PEM 1                        Failed"
MIKROTIK_HEALTH = "  psu1-state: ok\n  psu2-state: fail\n  temperature: 41C\n  fan1-state: fail"
IOS_ENV = "FAN is OK\nSYSTEM TEMPERATURE is OK\nPOWER SUPPLY 1 is PRESENT and OK\nPOWER SUPPLY 2 is FAULTY"


class CpuTests(unittest.TestCase):
    def test_parsers(self):
        for text, want in ((IOS_CPU, 9.0), (NXOS, 5.5), (JUNOS, 5.0), (HUAWEI_CPU, 9.0), (COMWARE, 4.0),
                           (MIKROTIK, 37.0), (FORTI, 1.0), (ARISTA, 5.0)):
            self.assertEqual(health.parse_cpu(text), want, text)
        self.assertIsNone(health.parse_cpu("% Invalid input detected"))
        self.assertIsNone(health.parse_cpu(None))


class PowerTests(unittest.TestCase):
    def test_parsers(self):
        self.assertEqual(health.parse_power(IOS_POWER), [{"name": "PSU 1A", "state": "ok"},
                                                         {"name": "PSU 1B", "state": "absent"}])
        self.assertEqual(health.parse_power(IOS_ENV), [{"name": "POWER SUPPLY 1", "state": "ok"},
                                                       {"name": "POWER SUPPLY 2", "state": "failed"}])
        self.assertEqual([p["state"] for p in health.parse_power(HUAWEI_POWER)], ["ok", "failed"])
        self.assertEqual(health.parse_power(JUNOS_PEM), [{"name": "PEM 0", "state": "ok"},
                                                         {"name": "PEM 1", "state": "failed"}])
        self.assertEqual([p["state"] for p in health.parse_power(MIKROTIK_HEALTH)], ["ok", "failed"])

    def test_assess(self):
        self.assertEqual(health.assess(None, []), "unknown")
        self.assertEqual(health.assess(20, [{"name": "a", "state": "ok"}]), "ok")
        self.assertEqual(health.assess(80, []), "warning")
        self.assertEqual(health.assess(95, []), "critical")
        self.assertEqual(health.assess(5, [{"name": "a", "state": "failed"}]), "critical")
        self.assertEqual(health.assess(5, [{"name": "a", "state": "absent"}]), "ok")

    def test_reading_uses_first_parsable_output(self):
        outputs = {"show processes cpu | include CPU utilization": "% Invalid input", "show cpu": IOS_CPU,
                   "show environment power": IOS_POWER}
        r = health.reading(1, datetime(2026, 1, 1), "cisco_ios", outputs)
        self.assertEqual((r.cpu, r.status, len(r.psus)), (9.0, "ok", 2))


class CommandSafetyTests(unittest.TestCase):
    def test_every_health_command_is_read_only(self):
        for device_type in health.COMMANDS:
            for cmd in health.all_commands(device_type):
                self.assertEqual(command_problem(cmd), "", f"{device_type}: {cmd}")

    def test_parse_commands(self):
        self.assertEqual(parse_commands("show version\n\n# note\ndisplay power"), ["show version", "display power"])
        for bad in ("", "configure terminal", "show run ; reload", "show run | tee x", "\n".join(["show clock"] * 11)):
            with self.assertRaises(ValidationError, msg=bad):
                parse_commands(bad)

    def test_targets(self):
        self.assertEqual(check_targets(["2", 1, 2]), [2, 1])
        with self.assertRaises(ValidationError):
            check_targets([])
        with self.assertRaises(ValidationError):
            check_targets(["x"])


if __name__ == "__main__":
    unittest.main()
