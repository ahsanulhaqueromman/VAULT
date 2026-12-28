"""Exercise the SSH client's trust decisions without opening sockets or creating host keys."""
import importlib.util
import sys
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


def offline_client():
    modules = {name: mock.MagicMock() for name in (
        "django.conf", "netmiko", "netmiko.exceptions", "paramiko.hostkeys",
        "netmiko.cisco.cisco_ios", "netmiko.fortinet.fortinet_ssh", "core.netguard", "core.crypto",
    )}
    modules["netmiko.exceptions"].ReadTimeout = TimeoutError
    modules["netmiko.cisco.cisco_ios"].CiscoIosSSH = object
    modules["netmiko.fortinet.fortinet_ssh"].FortinetSSH = object
    spec = importlib.util.find_spec("infrastructure.backups.ssh_client")
    client = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, modules), mock.patch("importlib.metadata.version", return_value="4.0.0"):
        spec.loader.exec_module(client)
    return client


class HostTrustTests(unittest.TestCase):
    def test_quarantined_or_empty_pin_never_becomes_first_contact(self):
        client = offline_client()
        target = mock.Mock()
        target.name = "device.known_hosts"
        target.is_symlink.return_value = False
        with mock.patch.object(client, "repair_known_hosts_file", side_effect=[{"quarantined": 1}, {"quarantined": 0}]), \
                mock.patch.object(client, "_has_pinned_host_key", return_value=False):
            for _ in range(2):
                with self.assertRaises(ValueError):
                    client._strict_host_key(target)
        target.lstat.side_effect = FileNotFoundError
        target.parent.iterdir.return_value = [Path(target.name + ".corrupt-old")]
        with self.assertRaises(ValueError):
            client._strict_host_key(target)
        target.parent.iterdir.return_value = []
        self.assertFalse(client._strict_host_key(target))

    def test_unreadable_pin_is_an_error(self):
        client = offline_client()
        with mock.patch.object(Path, "read_text", side_effect=PermissionError), self.assertRaises(ValueError):
            client._has_pinned_host_key("unreadable")

    def test_save_failure_disconnects_before_commands(self):
        client = offline_client()
        device = SimpleNamespace(id=1, device_type="cisco_ios", username="fixture", password="", secret="", port=22)
        client.settings = SimpleNamespace(SSH_TIMEOUT=5, SLOW_DEVICES=False, SSH_HOSTKEY_CHECK=True)
        client.crypto = mock.Mock()
        client.device_known_hosts_path = mock.Mock(return_value=Path("device.known_hosts"))
        client._cross_process_file_lock = mock.Mock(return_value=nullcontext())
        client._strict_host_key = mock.Mock(return_value=False)
        client._login = mock.Mock()
        client._remember_host_key = mock.Mock(side_effect=OSError)
        with self.assertRaisesRegex(ValueError, "persist SSH host key"):
            with client.open_session(device, approved_ip="192.0.2.1"):
                self.fail("No commands should run without a saved key")
        client._login.return_value.disconnect.assert_called_once_with()
