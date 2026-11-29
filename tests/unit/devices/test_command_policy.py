"""Custom backup commands: only read-only commands whose output secret masking can still read."""
import unittest

from domain.devices.command_policy import command_problem


class CommandPolicyTests(unittest.TestCase):
    def test_allowed(self):
        for cmd in ("show running-config", "display current-configuration | exclude ntp",
                    "show configuration | display set", "show configuration | display set | no-more",
                    "show configuration | display inheritance", "/export", "/export terse",
                    "show full-configuration | grep -v uptime"):
            self.assertEqual(command_problem(cmd), "", cmd)

    def test_formats_that_hide_secrets_from_masking(self):
        for cmd in ("show configuration | display json", "show configuration | display xml",
                    "show configuration | display set | display json",
                    "show configuration | display set | trim 40", "show running-config | trim 20"):
            self.assertNotEqual(command_problem(cmd), "", cmd)

    def test_changing_or_chained_commands(self):
        for cmd in ("configure terminal", "show run ; reload", "show run | redirect tftp://1.1.1.1/x",
                    "/system reboot", "/export show-sensitive", "copy running-config tftp://1.1.1.1/x",
                    "show run | save /tmp/x", ""):
            self.assertNotEqual(command_problem(cmd), "", cmd)


if __name__ == "__main__":
    unittest.main()
