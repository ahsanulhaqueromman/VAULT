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

    def test_line_editing_keys_cannot_smuggle_a_second_command(self):
        # a CLI line editor acts on these: Ctrl-U erased "show ..." and the device ran what followed
        for cmd in ("show configuration\x15clear bgp neighbor all", "show run\x15reload", "show\x17x reload",
                    "show run\tx", "show run\x1aconfigure terminal", "show run\x1b[A", "show run\x03",
                    "show run\x7f", "show run\x00", "show run\x0b", "show run\x9bx", "show run\u2028reload",
                    "show running-config\n", "show run\rreload"):
            self.assertIn("printable ASCII", command_problem(cmd), repr(cmd))

    def test_every_built_in_vendor_command_is_allowed(self):
        from domain.devices.vendors import VENDORS
        for key, vendor in VENDORS.items():
            if vendor.cmd:
                self.assertEqual(command_problem(vendor.cmd), "", f"{key}: {vendor.cmd!r}")


if __name__ == "__main__":
    unittest.main()
