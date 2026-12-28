import unittest

from domain.backups.folder_ownership import NAME_MAX, folder_for


class FolderOwnershipTests(unittest.TestCase):
    def test_first_device_keeps_its_hostname(self):
        self.assertEqual(folder_for("core-sw", "10.0.0.1", None, False), "core-sw")
        self.assertEqual(folder_for("core-sw", "10.0.0.1", "10.0.0.1", True), "core-sw")

    def test_same_hostname_on_another_device_gets_its_own_folder(self):
        self.assertEqual(folder_for("Switch", "10.0.0.2", "10.0.0.1", True), "Switch_10_0_0_2")

    def test_spoofed_hostname_cannot_join_another_history(self):
        self.assertNotEqual(folder_for("core-router", "192.0.2.66", "10.0.0.1", True), "core-router")

    def test_owner_gone_from_inventory_hands_folder_over(self):
        self.assertEqual(folder_for("edge-1", "10.0.0.9", "10.0.0.1", False), "edge-1")

    def test_long_names_keep_the_address(self):
        name = folder_for("x" * 120, "10.0.0.2", "10.0.0.1", True)
        self.assertEqual(len(name), NAME_MAX)
        self.assertTrue(name.endswith("_10_0_0_2"))

    def test_long_fqdn_never_exceeds_name_max(self):
        fqdn = "a" * 120 + ".example.net"
        name = folder_for("Core-SW", fqdn, "10.0.0.1", True)
        self.assertLessEqual(len(name), NAME_MAX)
        self.assertTrue(name.startswith("Core-SW_"))


if __name__ == "__main__":
    unittest.main()
