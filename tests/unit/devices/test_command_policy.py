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

    def test_mikrotik_menu_paths_may_not_hide_an_action(self):
        # the old check accepted any words before print / export
        for cmd in ("/user remove admin print", "/system reset-configuration print", "/ip service disable www print",
                    "/interface disable ether1 print", "/system script run s1 export", "/user set admin print",
                    "/ip address add print", "/export file=backup", "/export compact file=x",
                    "/ip firewall filter export file=fw", "/log print file=x"):
            self.assertNotEqual(command_problem(cmd), "", cmd)

    def test_mikrotik_read_only_paths_still_allowed(self):
        for cmd in ("/export", "/export terse", "/export compact", "/ip address print", "/ip firewall filter export",
                    "/interface print detail", "/system identity print", "/ip route print terse",
                    "/routing bgp connection print"):
            self.assertEqual(command_problem(cmd), "", cmd)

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

    def test_mikrotik_brackets_and_backup_actions_rejected(self):
        for cmd in (
            "/export [/system reset-configuration no-defaults=yes]",
            "/export [/user add name=backdoor password=pass group=full]",
            "/export [/interface disable 0]",
            "/system backup save print",
            "/system backup load print",
        ):
            self.assertNotEqual(command_problem(cmd), "", cmd)

    def test_unix_find_actions_and_flags_rejected(self):
        for cmd in (
            "ls | find . -maxdepth 0 -exec id +",
            "ls | find . -delete",
            "dir | find / -execdir sh +",
            "ls | find . -fprint /tmp/x",
        ):
            self.assertNotEqual(command_problem(cmd), "", cmd)
        self.assertEqual(command_problem("show configuration | find bgp"), "")

    def test_pem_exclusion_filters_rejected_but_normal_exclude_allowed(self):
        for cmd in (
            "display current-configuration | exclude BEGIN",
            "show run | grep -v PRIVATE",
            "show run | except -----",
        ):
            self.assertNotEqual(command_problem(cmd), "", cmd)
        for cmd in (
            "/export f=pwn",
            "/export fi=x",
            "/ip address print to-f=out",
            "/export show-s",
            "/export show-sens",
        ):
            self.assertNotEqual(command_problem(cmd), "", cmd)
        self.assertEqual(command_problem("display current-configuration | exclude backend"), "")
        self.assertEqual(command_problem("display current-configuration | exclude ntp"), "")

    def test_combined_grep_flags_mikrotik_show_abbrev_and_path_args_rejected(self):
        for cmd in (
            "show run | grep -iv BEGIN",
            "show run | egrep -Ev PRIVATE",
            "show run | exclude ----",
            "show run | exclude RSA",
            "show full-configuration | exclude snmp",
            "show full-configuration | grep -iv community",
            "/export show",
            "/export sho",
            "/export sh",
            "export show",
            'ls | grep "" /etc/shadow',
            "ls | grep x ../secret",
        ):
            self.assertNotEqual(command_problem(cmd), "", cmd)
        self.assertEqual(command_problem("show full-configuration | grep -v uptime"), "")


if __name__ == "__main__":
    unittest.main()
