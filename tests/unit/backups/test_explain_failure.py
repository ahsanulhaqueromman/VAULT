"""explain_failure: the TCP probe that explains a failed SSH connect only goes to an address netguard allows."""
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from netmiko.exceptions import NetmikoTimeoutException

from infrastructure.backups import ssh_client

DEVICE = SimpleNamespace(ip="sw1.example.net", port=22)


class ExplainFailureProbeTests(unittest.TestCase):
    def test_probe_uses_the_vetted_address(self):
        with mock.patch.object(ssh_client, "resolve_allowed_host", return_value="192.0.2.10"), \
                mock.patch.object(ssh_client, "probe_tcp", return_value="TCP port 22 refused") as probe:
            text = ssh_client.explain_failure(NetmikoTimeoutException("TCP connection failed"), DEVICE)
        probe.assert_called_once_with("192.0.2.10", 22)
        self.assertIn("TCP port 22 refused", text)

    def test_no_probe_when_the_address_is_not_allowed(self):
        # a hostname that now resolves to loopback or outside DBMS_ALLOWED_NETWORKS is never connected to
        with mock.patch.object(ssh_client, "resolve_allowed_host", return_value=None), \
                mock.patch.object(ssh_client, "probe_tcp") as probe:
            text = ssh_client.explain_failure(NetmikoTimeoutException("TCP connection failed"), DEVICE)
        probe.assert_not_called()
        self.assertIn("not allowed", text)

    def test_reject_policy_algorithm_switch_is_permanent_host_key_change(self):
        exc = Exception("Server '10.0.0.1' not found in known_hosts")
        self.assertEqual(ssh_client.failure_kind(exc), "permanent")
        text = ssh_client.explain_failure(exc, DEVICE)
        self.assertIn("SSH host key CHANGED", text)
        self.assertIn("data/hostkeys/", text)

    def test_has_pinned_host_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            kh = Path(tmp) / "device.known_hosts"
            kh.write_text("# comment only\n\n", encoding="utf-8")
            self.assertFalse(ssh_client._has_pinned_host_key(kh))
            kh.write_text(
                "10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n",
                encoding="utf-8",
            )
            self.assertTrue(ssh_client._has_pinned_host_key(kh))


if __name__ == "__main__":
    unittest.main()
