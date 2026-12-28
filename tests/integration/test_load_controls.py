"""Exercise server-side load limits without sending packets or using production settings."""
from unittest.mock import patch

from django.core.cache import cache
from django.core.checks import Tags, run_checks
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings

from config import container
from domain.snmp.entities import DeviceSnmp
from infrastructure.accounts.models import User
from infrastructure.snmp.services import _poll_results
from presentation.snmp import views


class DeploymentAndSweepTests(SimpleTestCase):
    def test_results_are_bounded_and_complete(self):
        consumed = []
        def targets():
            for item in range(40):
                consumed.append(item)
                yield item

        results = _poll_results(lambda item: item, targets(), 3)
        first = next(results)
        self.assertEqual(len(consumed), 3)
        self.assertCountEqual([first, *results], range(40))

    @override_settings(SSH_HOSTKEY_CHECK=False, REVEAL_SAVED_PASSWORDS=True,
                       SETUP_FROM_ANYWHERE=True, ALLOWED_DEVICE_NETWORKS=[])
    def test_deployment_warnings_are_opt_in(self):
        def vault_checks(deploy):
            return {w.id for w in run_checks(tags=[Tags.security], include_deployment_checks=deploy)
                    if w.id.startswith("vault.")}
        self.assertFalse(vault_checks(False))
        self.assertEqual(vault_checks(True), {"vault.W001", "vault.W002", "vault.W003", "vault.W005"})
        with self.settings(ALLOWED_DEVICE_NETWORKS=["invalid"]):
            self.assertIn("vault.W004", vault_checks(True))
        with self.settings(ALLOWED_DEVICE_NETWORKS=["192.0.2.0/24"], SSH_HOSTKEY_CHECK=True,
                           REVEAL_SAVED_PASSWORDS=False, SETUP_FROM_ANYWHERE=False):
            self.assertFalse(vault_checks(True))


class ManualPollTests(TestCase):
    def setUp(self):
        self.req = RequestFactory().post("/api/snmp/devices/1/poll")
        self.req.user = User.objects.create(username="operator1", role="operator")
        self.uc = container.snmp()
        cache.delete("snmp:manual-poll:1")
        self.addCleanup(cache.delete, "snmp:manual-poll:1")

    def test_cooldown_blocks_duplicate_manual_poll(self):
        with patch.object(self.uc, "poll_device", return_value=DeviceSnmp(device_id=1, last_status="OK")) as poll:
            self.assertEqual(views.device_poll(self.req, 1).status_code, 200)
            response = views.device_poll(self.req, 1)
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response["Retry-After"], "10")
            poll.assert_called_once_with(1)

    def test_busy_and_inflight_polls_do_not_start_extra_reads(self):
        with patch.object(self.uc, "poll_device") as poll:
            for busy in ({1}, {2, 3, 4}):
                with self.subTest(busy=busy), patch.object(views, "_active_polls", busy):
                    self.assertEqual(views.device_poll(self.req, 1).status_code, 429)
            poll.assert_not_called()
