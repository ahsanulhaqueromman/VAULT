"""Backup on configuration change waits for the save: which change events save the configuration, per vendor."""
import unittest

from domain.commandlog.syslog_parsers import parse, saves_config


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

    def test_juniper(self):
        self.assertTrue(saves_config("juniper", "commit"))
        self.assertTrue(saves_config("juniper", "commit confirmed 5"))
        self.assertFalse(saves_config("juniper", "commit check"))
        self.assertFalse(saves_config("juniper", "set system host-name mx1"))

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


if __name__ == "__main__":
    unittest.main()
