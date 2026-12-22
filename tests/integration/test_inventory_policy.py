"""Check the exact probe used on the installed server, with no network traffic."""
import io
import json
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase, override_settings

from core.checks import device_protection
from core.netguard import resolve_allowed_host, resolve_ping_target
from deploy.maintenance.restrict_device_networks import PROBE, plan
from infrastructure.backups.models import BackupJob
from infrastructure.devices.models import Device


@override_settings(ALLOWED_DEVICE_NETWORKS=[])
class InventoryProbeTests(TestCase):
    def probe(self, candidate=None):
        output = io.StringIO()
        with self.settings(ALLOWED_DEVICE_NETWORKS=[]), patch("sys.stdin", io.StringIO(json.dumps(candidate))), \
                patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS lookup")), \
                patch("sys.stdout", output):
            call_command("shell", "--no-imports", "-c", PROBE, stdout=output)
        return json.loads(output.getvalue())

    def test_warning_clears_only_after_every_exact_target_is_covered(self):
        for host in ("10.1.2.3", "2001:db8::4"):
            Device.objects.create(ip=host, device_type="cisco_ios")
        current = self.probe()
        self.assertIn("vault.W005", {w.id for w in device_protection(None)})
        entries = plan(current)
        self.assertEqual(self.probe(entries), dict(current, networks=entries))
        self.assertEqual(self.probe(entries[:1])["blocked"], 1)
        with self.settings(ALLOWED_DEVICE_NETWORKS=entries):
            self.assertFalse({"vault.W004", "vault.W005"} & {w.id for w in device_protection(None)})
            for target in ("10.1.2.4", "2001:db8::5"):
                self.assertIsNone(resolve_allowed_host(target))
                self.assertIsNone(resolve_ping_target(target))

    def test_unsafe_targets_and_unfinished_jobs_are_detected_without_probing(self):
        Device.objects.create(ip="127.0.0.1", device_type="cisco_ios")
        Device.objects.create(ip="router.example", device_type="cisco_ios")
        BackupJob.objects.create(id="testjob", total=2, finished=False)
        state = self.probe()
        self.assertEqual(state["blocked"], 1)
        self.assertTrue(state["busy"])
        with self.assertRaises(ValueError):
            plan(state)
