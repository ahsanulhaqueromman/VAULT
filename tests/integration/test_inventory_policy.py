"""Check the exact probe used on the installed server, with no network traffic."""
import io
import ipaddress
import json
from unittest.mock import patch

from django.core.management import call_command
from django.db import transaction
from django.test import RequestFactory, TestCase, override_settings

from config import container
from core.checks import device_protection
from core.netguard import batch_policy, may_ping, resolve_allowed_host, resolve_ping_target
from deploy.maintenance.restrict_device_networks import PROBE, plan
from domain.shared.errors import ValidationError
from infrastructure.accounts.models import User
from infrastructure.backups.models import BackupJob
from infrastructure.backups.services import backup_device
from infrastructure.devices.models import Device
from infrastructure.monitoring.services import ping_many
from infrastructure.snmp.client import UdpSnmpClient
from presentation.devices import views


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
        self.assertEqual(self.probe(["inventory"]), dict(current, networks=["inventory"]))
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


@override_settings(ALLOWED_DEVICE_NETWORKS=["inventory"])
class LiveInventoryTests(TestCase):
    def setUp(self):
        self.user = User.objects.create(username="admin1", role="admin")
        self.client_snmp = UdpSnmpClient()
        dispatch = patch.object(container.devices().initial_backup, "start", return_value="queued")
        self.start = dispatch.start()
        self.addCleanup(dispatch.stop)

    def request(self, view, method, data, *args, status=200):
        request = getattr(RequestFactory(), method)("/api/devices", data, content_type="application/json")
        request.user = self.user
        response = view(request, *args)
        self.assertEqual(response.status_code, status, response.content)
        return json.loads(response.content)

    def assert_allowed(self, host):
        self.assertEqual(resolve_allowed_host(host), host)
        self.assertEqual(resolve_ping_target(host), host)
        self.assertEqual(self.client_snmp._resolve_pinned(host), host)

    def assert_denied(self, host):
        self.assertIsNone(resolve_allowed_host(host))
        self.assertFalse(may_ping(host))
        self.assertIsNone(resolve_ping_target(host))
        with self.assertRaises(ValidationError):
            self.client_snmp._resolve_pinned(host)

    def test_add_move_delete_and_queued_ssh(self):
        ip, new = "10.1.2.3", "2001:db8::4"
        self.assert_denied(ip)
        self.assertNotIn("vault.W005", {w.id for w in device_protection(None)})
        payload = {"ip": ip, "device_type": "cisco_ios"}
        added = self.request(views.devices, "post", payload)
        pk = added["id"]
        self.assertEqual(added["initial_backup"], "queued")
        self.assert_allowed(ip)
        stale = container.devices().get(pk)
        self.request(views.device_detail, "put", dict(payload, ip=new), pk)
        self.assert_denied(ip)
        self.assert_allowed(new)
        # Even reassignment of the old IP to another device must not revive its preflight.
        Device.objects.create(ip=ip, device_type="cisco_ios")
        with patch("infrastructure.backups.ssh_client.fetch_config") as ssh:
            result = backup_device(stale, preflight={"approved_ip": ip, "ping": {"up": True}})
            self.assertEqual(result["failure"], "permanent")
            ssh.assert_not_called()
        self.request(views.device_detail, "delete", {}, pk)
        self.assert_denied(new)
        self.assert_allowed(ip)

    def test_bulk_import_poll_and_delete_all(self):
        ips = ["10.1.1.1", "172.20.2.3", "192.0.2.4"]
        payload = {"lines": "\n".join(ips), "device_type": "cisco_ios"}
        self.assertEqual(self.request(views.import_devices, "post", payload)["added"], 3)
        with patch("infrastructure.monitoring.services._ping_targets", return_value=[{"up": True}] * 3) as send:
            with self.assertNumQueries(1):
                result = ping_many([*ips, "192.0.2.5"])
            self.assertEqual(send.call_args.args[0], ips)
            self.assertFalse(result[-1]["up"])
        with self.assertNumQueries(1):
            snmp = UdpSnmpClient(policy=batch_policy(ips))
            self.assertEqual([snmp._resolve_pinned(host) for host in ips], ips)
        self.request(views.bulk_delete, "post", {"all": True})
        for host in ips:
            self.assert_denied(host)

    def test_operator_cannot_expand_live_policy(self):
        self.user.role = "operator"
        device = Device.objects.create(ip="10.0.0.1", device_type="cisco_ios")
        data = {"ip": "10.0.0.2", "device_type": "cisco_ios"}
        self.request(views.devices, "post", data, status=403)
        self.request(views.import_devices, "post", dict(data, lines=data["ip"]), status=403)
        self.request(views.device_detail, "put", data, device.pk, status=403)
        self.start.assert_not_called()
        self.assert_denied(data["ip"])
        self.request(views.device_detail, "put", dict(data, ip=device.ip, name="changed"), device.pk)
        self.assert_allowed(device.ip)

    def test_rollback_and_hostname_validation(self):
        with transaction.atomic():
            Device.objects.create(ip="10.0.0.10", device_type="cisco_ios")
            transaction.set_rollback(True)
        self.assert_denied("10.0.0.10")
        Device.objects.create(ip="core.example", device_type="cisco_ios")
        with patch("core.netguard.socket.getaddrinfo") as lookup:
            self.assert_denied("other.example")
            lookup.assert_not_called()
        with patch("core.netguard._resolve", return_value=[ipaddress.ip_address("10.1.2.3")]):
            self.assertEqual(resolve_ping_target("core.example"), "10.1.2.3")
        with patch("core.netguard._resolve", return_value=[ipaddress.ip_address("10.1.2.3"),
                                                           ipaddress.ip_address("127.0.0.1")]):
            self.assert_denied("core.example")

    def test_inventory_errors_never_fall_back_to_unrestricted_access(self):
        with patch("core.netguard._inventory_hosts", side_effect=RuntimeError("unavailable")), \
                patch("infrastructure.monitoring.services._ping_targets") as send, \
                patch("core.netguard._resolve") as resolve:
            with self.assertRaises(RuntimeError):
                ping_many(["10.0.0.1"])
            with self.assertRaises(RuntimeError):
                resolve_allowed_host("core.example")
            send.assert_not_called()
            resolve.assert_not_called()

    @override_settings(ALLOWED_DEVICE_NETWORKS=["10.0.0.0/24"])
    def test_static_network_limits_are_not_expanded_by_inventory(self):
        Device.objects.create(ip="192.0.2.4", device_type="cisco_ios")
        self.assert_denied("192.0.2.4")
        self.assert_allowed("10.0.0.5")
