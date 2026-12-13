"""Monitoring ping service: fast live probes, Linux -n flag, and 2-strike cache synchronization."""
from contextlib import contextmanager
import sys
import unittest
from types import SimpleNamespace
from unittest import mock


class FakeCache:
    def __init__(self, initial=None):
        self.data = dict(initial or {})

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, timeout=None):
        self.data[key] = value


def _clear_services_module():
    sys.modules.pop("infrastructure.monitoring.services", None)
    pkg = sys.modules.get("infrastructure.monitoring")
    if pkg is not None and hasattr(pkg, "services"):
        delattr(pkg, "services")


@contextmanager
def _with_services(cache_obj, ping_seconds=300, ping_timeout_ms=1500, ping_attempts=2, pairs=()):
    settings = SimpleNamespace(
        PING_SECONDS=ping_seconds,
        PING_TIMEOUT_MS=ping_timeout_ms,
        PING_ATTEMPTS=ping_attempts,
        PING_WORKERS=20,
    )
    django_conf = mock.MagicMock(settings=settings)
    django_cache = mock.MagicMock(cache=cache_obj)
    devices_mod = mock.MagicMock()
    devices_mod.id_ip_pairs.return_value = list(pairs)
    netguard_mod = mock.MagicMock()
    netguard_mod.resolve_ping_target.side_effect = lambda ip: ip

    fake = {
        "django": mock.MagicMock(),
        "django.conf": django_conf,
        "django.core": mock.MagicMock(),
        "django.core.cache": django_cache,
        "django.utils": mock.MagicMock(),
        "infrastructure.devices": mock.MagicMock(queries=devices_mod),
        "infrastructure.devices.queries": devices_mod,
        "infrastructure.monitoring.models": mock.MagicMock(),
        "core.netguard": netguard_mod,
    }
    _clear_services_module()
    with mock.patch.dict(sys.modules, fake):
        from infrastructure.monitoring import services
        try:
            yield services
        finally:
            _clear_services_module()


class PingServiceTests(unittest.TestCase):
    def test_linux_ping_host_passes_numeric_flag_and_parses_rtt(self):
        cache_obj = FakeCache()
        with _with_services(cache_obj) as services:
            completed = SimpleNamespace(stdout="64 bytes from 10.252.0.150: icmp_seq=1 ttl=64 time=2.40 ms\n",
                                        stderr="", returncode=0)
            with mock.patch.object(services, "IS_WIN", False), \
                    mock.patch.object(services.subprocess, "run", return_value=completed) as run_mock:
                res = services.ping_host("10.252.0.150", timeout_ms=1000, attempts=1)
            self.assertEqual(res, {"up": True, "ms": 2.4})
            run_mock.assert_called_once()
            self.assertEqual(run_mock.call_args[0][0], ["ping", "-n", "-c", "1", "-W", "1", "10.252.0.150"])

    def test_ping_devices_uses_fast_single_pass_and_updates_existing_cache_with_two_strike_hysteresis(self):
        from infrastructure.monitoring.cache_keys import FAILS_KEY, LATEST_KEY
        cache_obj = FakeCache({
            LATEST_KEY: {"1": {"up": True, "ms": 2.0}, "2": {"up": False, "ms": None}, "3": {"up": True, "ms": 1.0}},
            FAILS_KEY: {"1": 0, "2": 2, "3": 0},
        })
        with _with_services(cache_obj, ping_seconds=300, ping_timeout_ms=1500, ping_attempts=2,
                            pairs=[(1, "10.0.0.1"), (2, "10.0.0.2")]) as services:
            first = [{"up": False, "ms": None}, {"up": True, "ms": 1.5}]
            with mock.patch.object(services, "ping_many", return_value=first) as pm:
                out1 = services.ping_devices({1, 2})
            pm.assert_called_once_with(["10.0.0.1", "10.0.0.2"], recheck=False, timeout_ms=1000, attempts=1)
            self.assertEqual(out1, {"1": {"up": False, "ms": None}, "2": {"up": True, "ms": 1.5}})
            # 1st miss on previously-up device 1 stays UP in shared cache (2-strike rule); device 2 recovers immediately
            self.assertEqual(cache_obj.data[LATEST_KEY]["1"], {"up": True, "ms": 2.0})
            self.assertEqual(cache_obj.data[FAILS_KEY]["1"], 1)
            self.assertEqual(cache_obj.data[LATEST_KEY]["2"], {"up": True, "ms": 1.5})
            self.assertEqual(cache_obj.data[FAILS_KEY]["2"], 0)

            second = [{"up": False, "ms": None}, {"up": True, "ms": 1.2}]
            with mock.patch.object(services, "ping_many", return_value=second):
                services.ping_devices({1, 2})
            # 2nd consecutive miss flips device 1 Offline in shared cache; untouched device 3 stays intact
            self.assertEqual(cache_obj.data[LATEST_KEY]["1"], {"up": False, "ms": None})
            self.assertEqual(cache_obj.data[FAILS_KEY]["1"], 2)
            self.assertEqual(cache_obj.data[LATEST_KEY]["3"], {"up": True, "ms": 1.0})

    def test_ping_devices_does_not_create_partial_cache_before_first_full_sweep(self):
        from infrastructure.monitoring.cache_keys import FAILS_KEY, LATEST_KEY
        cache_obj = FakeCache()
        with _with_services(cache_obj, pairs=[(1, "10.0.0.1")]) as services:
            with mock.patch.object(services, "ping_many", return_value=[{"up": True, "ms": 0.9}]):
                out = services.ping_devices({1})
            self.assertEqual(out, {"1": {"up": True, "ms": 0.9}})
            self.assertNotIn(LATEST_KEY, cache_obj.data)
            self.assertNotIn(FAILS_KEY, cache_obj.data)


if __name__ == "__main__":
    unittest.main()
