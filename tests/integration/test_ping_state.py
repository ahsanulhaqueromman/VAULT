"""Web readers see the same expiring state as the background worker."""
from datetime import timedelta
from unittest.mock import patch

from django.core.cache import cache
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

from infrastructure.devices.models import Device
from infrastructure.devices.repositories import DjangoDeviceRepository
from infrastructure.monitoring import services
from infrastructure.monitoring.adapters import PingMonitor
from infrastructure.monitoring.cache_keys import LATEST_KEY
from infrastructure.monitoring.models import PingState


@override_settings(PING_SECONDS=60)
class SharedPingTests(TransactionTestCase):
    def move(self, pk):
        repo = DjangoDeviceRepository()
        with repo.edit(pk) as device:
            device.ip = "192.0.2.99"
            repo.save(device, reset_backup=True)

    def test_ip_edit_drops_old_state_without_announcing_recovery(self):
        first = Device.objects.create(ip="192.0.2.10", device_type="cisco_ios")
        second = Device.objects.create(ip="192.0.2.11", device_type="cisco_ios")
        monitor = PingMonitor()
        down, up = {"up": False, "ms": None}, {"up": True, "ms": 1}
        with patch.object(services, "ping_many", return_value=[down, up]), \
                patch.object(services, "_send_transition") as send:
            services.ping_monitor_tick()
            with patch.object(services, "ping_many", return_value=[down]):
                services.ping_devices([first.pk])
            self.move(first.pk)
            self.assertEqual(monitor.latest(), {str(second.pk): up})
            self.assertNotIn(first.pk, monitor.fail_sweeps())
            self.assertNotIn(first.pk, monitor.down_since())
            self.assertIsNone(monitor.offline_alerts()["notice"])
            with patch.object(services, "ping_many", return_value=[up]) as probe:
                self.assertEqual(services.ping_devices([first.pk]), {str(first.pk): up})
                self.assertEqual(probe.call_args.args[0], ["192.0.2.99"])
            with patch.object(services, "ping_many", return_value=[up, up]):
                services.ping_monitor_tick()
            self.assertEqual(monitor.offline_alerts()["events"], [])
            send.assert_not_called()

    def test_sweep_discards_results_for_an_address_changed_during_ping(self):
        device = Device.objects.create(ip="192.0.2.20", device_type="cisco_ios")

        def move_during_probe(ips):
            self.move(device.pk)
            return [{"up": False, "ms": None}]

        with patch.object(services, "ping_many", side_effect=move_during_probe):
            services.ping_monitor_tick()
        self.assertEqual(services.ping_devices(), {})

    def test_sweep_live_transition_and_expiry_survive_local_cache_loss(self):
        device = Device.objects.create(ip="192.0.2.8", name="switch", device_type="cisco_ios")
        key = str(device.pk)
        failed = {"up": False, "ms": None}
        with patch.object(services, "ping_many", return_value=[failed]):
            services.ping_monitor_tick()
        cache.clear()
        monitor = PingMonitor()
        self.assertEqual(monitor.latest(), {key: failed})
        self.assertEqual(monitor.fail_sweeps()[device.pk], 1)
        self.assertTrue(monitor.offline_alerts()["notice"])
        with patch.object(services, "_send_transition", return_value=True):
            services._merge_live_ping_cache({key: {"up": True, "ms": 1.5}})
        cache.clear()
        self.assertEqual(services.ping_devices()[key]["ms"], 1.5)
        alerts = monitor.offline_alerts()
        self.assertIsNone(alerts["notice"])
        self.assertEqual(alerts["events"][-1]["seq"], alerts["seq"])
        PingState.objects.filter(pk=LATEST_KEY).update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertIsNone(monitor.latest())
        self.assertEqual(services.ping_devices(), {})
