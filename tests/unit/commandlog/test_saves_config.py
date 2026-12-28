"""Backup on configuration change waits for the save: which change events save the configuration, per vendor."""
import unittest

from domain.commandlog.syslog_parsers import newest_saves, parse, saves_config


class SavesConfigTests(unittest.TestCase):
    def test_huawei(self):
        for command in ("save", "save force", "save vrpcfg.zip"):
            self.assertTrue(saves_config("huawei", command), command)
        self.assertFalse(saves_config("huawei", "sysname core"))
        self.assertFalse(saves_config("huawei", "save", "Failure"))          # the device says the save failed

    def test_cisco(self):
        for command in ("write", "wr", "write memory", "wr mem", "do wr", "copy running-config startup-config",
                        "copy run start"):
            self.assertTrue(saves_config("cisco", command), command)
        for command in ("write erase", "write terminal", "interface Gi0/1", "copy tftp: startup-config"):
            self.assertFalse(saves_config("cisco", command), command)

    def test_bdcom_write_all(self):
        self.assertTrue(saves_config("cisco", "write all"))

    def test_juniper(self):
        self.assertTrue(saves_config("juniper", "commit"))
        self.assertTrue(saves_config("juniper", "commit and-quit"))
        self.assertTrue(saves_config("juniper", "commit (comment: none)"))       # UI_COMMIT
        self.assertFalse(saves_config("juniper", "commit check"))
        self.assertFalse(saves_config("juniper", "commit-check"))
        self.assertFalse(saves_config("juniper", "commit confirmed 5"))          # rolled back unless confirmed
        self.assertFalse(saves_config("juniper", "commit synchronize confirmed 5"))
        self.assertFalse(saves_config("juniper", "set system host-name mx1"))
        self.assertFalse(saves_config("huawei", "save logfile"))

    def test_juniper_commit_is_parsed_as_a_save(self):
        e = parse("<189>Dec  9 15:40:00 mx1 mgd[1234]: UI_COMMIT: User 'ahsan' requested 'commit' operation "
                  "(comment: none)", "juniper")
        self.assertTrue(saves_config(e["vendor"], e["command"], e["result"]))


class NewestSavesTests(unittest.TestCase):
    def test_a_change_after_the_save_leaves_the_device_unsaved(self):
        rows = [("a", 1, "huawei", "sysname x", "Success"), ("a", 2, "huawei", "save", "Success"),
                ("a", 3, "huawei", "vlan 10", "Success")]
        self.assertEqual(newest_saves(rows), {"a": 2})

    def test_cisco_configuration_finished_after_do_write(self):
        rows = [("r", 1, "cisco", "hostname R1", ""), ("r", 2, "cisco", "do write memory", ""),
                ("r", 3, "cisco", "configuration finished (from vty0)", "")]
        self.assertEqual(newest_saves(rows), {"r": 3})
        # but not when it closes a session that was never saved
        self.assertEqual(newest_saves([("r", 1, "cisco", "hostname R1", ""),
                                       ("r", 3, "cisco", "configuration finished (from vty0)", "")]), {})
        # a later configuration finished long after write memory is a real unsaved change, not an echo
        from domain.commandlog.syslog_parsers import change_state, is_change
        real, saved, _ = change_state([("r", 1, "cisco", "write memory", ""),
                                       ("r", 3600, "cisco", "configuration finished (from vty0)", "")])
        self.assertEqual(real, {"r": [3600]})
        self.assertEqual(saved, {"r": 1})
        self.assertFalse(is_change("?"))

    def test_juniper_change_log_written_during_the_commit(self):
        rows = [("j", 1, "juniper", "set system host-name mx1", ""), ("j", 2, "juniper", "commit", ""),
                ("j", 3, "juniper", "commit (comment: none)", ""),
                ("j", 4, "juniper", 'set: [system host-name] "mx0" -> "mx1"', "")]
        self.assertEqual(newest_saves(rows), {"j": 4})

    def test_juniper_commit_confirmed_waits_for_the_confirming_commit(self):
        rows = [("j", 1, "juniper", "set system host-name mx1", ""), ("j", 2, "juniper", "commit confirmed 5", ""),
                ("j", 3, "juniper", 'set: [system host-name] "mx0" -> "mx1"', "")]
        self.assertEqual(newest_saves(rows), {})
        self.assertEqual(newest_saves(rows + [("j", 4, "juniper", "commit", "")]), {"j": 4})

    def test_devices_are_kept_apart(self):
        rows = [("a", 1, "huawei", "save", ""), ("b", 2, "huawei", "vlan 10", ""),
                ("a", 3, "mikrotik", "/ip address add address=10.1.1.1/24", "")]
        self.assertEqual(newest_saves(rows), {"a": 3})

    def test_vendors_that_save_on_their_own(self):
        self.assertTrue(saves_config("mikrotik", "/ip address add address=10.1.1.1/24"))
        self.assertTrue(saves_config("fortinet", "Edit system.interface port1"))

    def test_unknown_vendor_never_counts_as_saved(self):
        self.assertFalse(saves_config("", "save"))

    def test_cisco_write_memory_from_the_eem_applet_is_kept(self):
        # exec commands come only from the applet; a save must reach the database, other changes do not
        e = parse("<189>820: R1: *Dec  9 15:40:00.080 BST: %HA_EM-5-LOG: VAULT-CLI-LOG: user=ahsan cmd=write memory",
                  "cisco")
        self.assertEqual((e["kind"], e["username"], e["command"]), ("change", "ahsan", "write memory"))
        self.assertIsNone(parse("<189>821: R1: *Dec  9 15:40:00.080 BST: %HA_EM-5-LOG: VAULT-CLI-LOG: user=ahsan "
                                "cmd=write erase", "cisco"))

    def test_arista_and_comware_saves_and_replies(self):
        from domain.commandlog.syslog_parsers import change_state
        for command in ("write memory", "copy running-config startup-config", "copy run start"):
            self.assertTrue(saves_config("arista", command), command)
        for command in ("save", "save force", "save vrpcfg.zip"):
            self.assertTrue(saves_config("comware", command), command)
        real, saved, _ = change_state([
            ("a", 1, "arista", "interface Ethernet1", ""),
            ("a", 2, "arista", "write memory", ""),
            ("a", 3, "arista", "configuration finished (from console)", ""),
        ])
        self.assertEqual((real, saved), ({"a": [1]}, {"a": 3}))
        real_cw, saved_cw, _ = change_state([
            ("c", 1, "comware", "vlan 10", ""),
            ("c", 2, "comware", "save", ""),
            ("c", 3, "comware", "Y", ""),
        ])
        self.assertEqual((real_cw, saved_cw), ({"c": [1]}, {"c": 3}))
        real_no, saved_no, _ = change_state([
            ("c", 1, "comware", "vlan 10", ""),
            ("c", 2, "comware", "save", ""),
            ("c", 3, "comware", "N", ""),
        ])
        self.assertEqual((real_no, saved_no), ({"c": [1]}, {}))

    def test_config_entry_is_distinct_from_views_privileges_and_mutations(self):
        from domain.commandlog.syslog_parsers import is_change, is_config_mode

        for vendor, command in (
            ("huawei", "system-view"), ("comware", " SYS "), ("huawei", "system-view immediately"),
            ("cisco", "CONF  T"), ("cisco", "configure terminal"), ("arista", "configure (from console)"),
            ("arista", "configure session campus"), ("juniper", "configure exclusive"),
            ("juniper", "configure private"), ("juniper", "edit"), ("fortinet", "config system interface"),
            ("bdcom", "config"), ("vsol", "conf term"), ("omada", "configure"),
        ):
            with self.subTest(command=command):
                self.assertTrue(is_config_mode(command, vendor))
                self.assertFalse(is_change(command, vendor))
        for command in ("enable", "super 3", "exit", "display current-configuration", "show run",
                        "configure replace flash:base.cfg force", "undo shutdown", "interface GE1/0/22",
                        "save", "description system-view", "system-view ; reboot", "configuration finished"):
            self.assertFalse(is_config_mode(command), command)
        self.assertFalse(is_config_mode("edit", "fortinet"))
        self.assertFalse(is_config_mode("config system interface", "cisco"))

    def test_vendor_modes_and_navigation_are_not_view_or_config_changes(self):
        from domain.commandlog.syslog_parsers import command_mode, is_change, change_state
        fixtures = (
            ("huawei", "system-view", "config-entry"), ("huawei", " quit ", "mode-exit"),
            ("huawei", "return", "mode-exit"), ("comware", "quit", "mode-exit"),
            ("cisco", "configure terminal", "config-entry"), ("cisco", "end", "mode-exit"),
            ("cisco", "exit-address-family", "mode-exit"), ("cisco", "disable", "privilege"),
            ("bdcom", "exit", "mode-exit"), ("arista", "exit", "mode-exit"),
            ("juniper", "edit interfaces ge-0/0/0", "config-entry"),
            ("juniper", "exit configuration-mode", "mode-exit"), ("juniper", "up 2", "navigate"),
            ("juniper", "top", "navigate"), ("juniper", "commit check", "config-check"),
            ("fortinet", "config system interface", "config-entry"), ("fortinet", "next", "mode-exit"),
            ("fortinet", "abort", "mode-exit"), ("fortinet", "end", "mode-exit"),
            ("mikrotik", "/quit", "mode-exit"), ("mikrotik", "..", "navigate"),
            ("", "exit", "mode-exit"),
        )
        for vendor, command, mode in fixtures:
            with self.subTest(command=command, vendor=vendor):
                self.assertEqual(command_mode(command, vendor), mode)
                self.assertFalse(is_change(command, vendor))
                self.assertEqual(change_state([("d", 1, vendor, command, "")]), ({}, {}, set()))
        for vendor, command in (
            ("cisco", "configure replace flash:base.cfg force"), ("cisco", "enable secret password"),
            ("cisco", "no shutdown"), ("huawei", "undo shutdown"), ("huawei", "description quit"),
            ("juniper", "set interfaces ge-0/0/0 disable"), ("juniper", "commit and-quit"),
            ("fortinet", "Edit system.interface port1 alias[old->new]"),
            ("fortinet", "set status down"), ("mikrotik", "/interface disable ether1"),
            ("mikrotik", "/ip address remove 1"), ("bdcom", "vlan 10"),
        ):
            with self.subTest(command=command, vendor=vendor):
                self.assertEqual(command_mode(command, vendor), "")
                self.assertTrue(is_change(command, vendor))
        for vendor, command in (("cisco", "do show running-config"), ("huawei", "display interface brief"),
                                ("juniper", "run show interfaces terse"), ("mikrotik", "/export terse")):
            self.assertEqual(command_mode(command, vendor), "")
            self.assertFalse(is_change(command, vendor))

    def test_native_syslog_mode_commands_preserve_text_and_do_not_become_logout(self):
        from domain.commandlog.syslog_parsers import command_mode
        for vendor, raw, command, mode in (
            ("huawei", '%%01SHELL/5/CMDRECORD(s)[3]:Recorded command information. (Task=VT0, Ip=192.0.2.1, User=alice, Command="quit", Result=Success)', "quit", "mode-exit"),
            ("comware", '%%10SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=192.0.2.1-User=alice; Command is return', "return", "mode-exit"),
            ("cisco", '%PARSER-5-CFGLOG_LOGGEDCMD: User:alice logged command:exit-address-family', "exit-address-family", "mode-exit"),
            ("bdcom", '%PARSER-5-CFGLOG_LOGGEDCMD: User:alice logged command:end', "end", "mode-exit"),
            ("juniper", "mgd[1234]: UI_CMDLINE_READ_LINE: User 'alice', command 'edit interfaces ge-0/0/0 '", "edit interfaces ge-0/0/0", "config-entry"),
            ("arista", "%ACCOUNTING-6-CMD: alice vty3 192.0.2.1 stop task_id=7 cmd=end", "end", "mode-exit"),
        ):
            with self.subTest(vendor=vendor):
                event = parse(raw, vendor)
                self.assertIsNotNone(event)
                self.assertEqual((event["kind"], event["command"]), ("command", command))
                self.assertEqual(command_mode(event["command"], event["vendor"]), mode)
        for vendor, raw in (
            ("fortinet", 'logid="0100044547" type="event" subtype="system" user="alice" ui="ssh(192.0.2.1)" action="Edit" cfgpath="system.interface" cfgobj="port1" cfgattr="alias[old->new]"'),
            ("mikrotik", "system,info interface ether1 changed by ssh:alice@192.0.2.1 (/interface set ether1 disabled=yes)"),
        ):
            event = parse(raw, vendor)
            self.assertIsNotNone(event)
            self.assertEqual(event["kind"], "change")
            self.assertEqual(command_mode(event["command"], event["vendor"]), "")

    def test_security_critical_commands_are_changes_not_read_only(self):
        from domain.commandlog.syslog_parsers import is_change
        for cmd in (
            "enable secret 5 $1$abc",
            "enable password secret",
            "configure replace flash:base.cfg force",
            "monitor session 1 source interface Gi0/1",
            "super password level 15 cipher xyz",
            "export route-policy RP_OUT",
        ):
            self.assertTrue(is_change(cmd), cmd)
        for cmd in ("enable", "en", "enable 15", "conf t", "configure terminal", "super 3",
                    "system-view", "/export terse", "export", "monitor traffic"):
            self.assertFalse(is_change(cmd), cmd)


if __name__ == "__main__":
    unittest.main()
