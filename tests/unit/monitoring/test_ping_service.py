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

    def test_ping_targets_uses_fping_for_small_lists_and_falls_back_when_unavailable(self):
        cache_obj = FakeCache()
        with _with_services(cache_obj) as services:
            targets = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]
            fping_res = [{"up": True, "ms": 1.0} for _ in targets]
            with mock.patch.object(services, "_fping_many", return_value=fping_res) as fm, \
                    mock.patch.object(services, "ping_host") as ph:
                out = services._ping_targets(targets, recheck=False, timeout_ms=1000, attempts=1)
            self.assertEqual(out, fping_res)
            fm.assert_called_once_with(targets, timeout_ms=1000, attempts=1)
            ph.assert_not_called()

            with mock.patch.object(services, "_fping_many", return_value=None), \
                    mock.patch.object(services, "ping_host", return_value={"up": True, "ms": 2.0}) as ph:
                out2 = services._ping_targets(targets[:2], recheck=False, timeout_ms=1000, attempts=1)
            self.assertEqual(out2, [{"up": True, "ms": 2.0}, {"up": True, "ms": 2.0}])
            self.assertEqual(ph.call_count, 2)

    def test_ping_transitions_and_offline_notice(self):
        from domain.monitoring import rules
        info = {"1": {"name": "core-rtr-01", "ip": "10.0.0.1"}, "2": {"name": "", "ip": "10.0.0.2"}}
        # Initial sweep with device 2 already down: no spurious down event, records down_since
        events0, ds0 = rules.ping_transitions({}, {"1": {"up": True}, "2": {"up": False}}, info, 100.0, {})
        self.assertEqual(events0, [])
        self.assertEqual(ds0, {"2": 100.0})
        # Device 1 goes down, device 2 recovers after 90 s
        events1, ds1 = rules.ping_transitions(
            {"1": {"up": True}, "2": {"up": False}},
            {"1": {"up": False}, "2": {"up": True}},
            info, 190.0, ds0,
        )
        self.assertEqual([e["kind"] for e in events1], ["down", "up"])
        self.assertEqual(events1[1]["down_s"], 90)
        self.assertEqual(ds1, {"1": 190.0})
        notice = rules.offline_notice([{"id": "1", "name": "core-rtr-01", "ip": "10.0.0.1"}])
        self.assertEqual((notice["key"], notice["severity"], notice["icon"], notice["count"]),
                         ("devices-offline", "critical", "offline", 1))
        self.assertIsNone(rules.offline_notice([]))

    def test_live_ping_records_down_and_recovery_events_and_respects_setting_toggle(self):
        from infrastructure.monitoring.cache_keys import EVENT_SEQ_KEY, EVENTS_KEY, FAILS_KEY, LATEST_KEY
        cache_obj = FakeCache({
            LATEST_KEY: {"1": {"up": True, "ms": 2.0}},
            FAILS_KEY: {"1": 0},
        })
        with _with_services(cache_obj, pairs=[(1, "10.0.0.1")]) as services:
            services.devices.device_names.return_value = [{"id": 1, "name": "edge-r1", "ip": "10.0.0.1"}]
            # 1st miss -> still UP under 2-strike rule, no transition event
            with mock.patch.object(services, "ping_many", return_value=[{"up": False, "ms": None}]):
                services.ping_devices({1})
            self.assertEqual(cache_obj.data.get(EVENT_SEQ_KEY, 0), 0)

            # 2nd miss -> flips DOWN, records event + Bell state
            with mock.patch.object(services, "ping_many", return_value=[{"up": False, "ms": None}]), \
                    mock.patch.object(services, "_setting_on", return_value=True):
                services.ping_devices({1})
            self.assertEqual(cache_obj.data[EVENT_SEQ_KEY], 1)
            self.assertEqual(cache_obj.data[EVENTS_KEY][0]["kind"], "down")
            state = services.offline_notification_state()
            self.assertEqual(state["seq"], 1)
            self.assertTrue(state["sound"])
            self.assertEqual(state["notice"]["title"], "1 device offline")
            self.assertEqual(state["notice"]["detail"], "edge-r1")

            # Recovery -> emits UP event; disabled toggle hides notice and events
            with mock.patch.object(services, "ping_many", return_value=[{"up": True, "ms": 1.1}]), \
                    mock.patch.object(services, "_setting_on", return_value=True):
                services.ping_devices({1})
            self.assertEqual(cache_obj.data[EVENT_SEQ_KEY], 2)
            self.assertEqual(cache_obj.data[EVENTS_KEY][-1]["kind"], "up")
            with mock.patch.object(services, "_setting_on", return_value=False):
                off_state = services.offline_notification_state()
            self.assertIsNone(off_state["notice"])
            self.assertEqual(off_state["events"], [])
            self.assertFalse(off_state["sound"])

    def test_maintenance_mode_suppresses_bell_and_transition_alerts(self):
        from infrastructure.monitoring.cache_keys import EVENT_SEQ_KEY, EVENTS_KEY, FAILS_KEY, LATEST_KEY
        cache_obj = FakeCache({
            LATEST_KEY: {"1": {"up": True, "ms": 2.0}},
            FAILS_KEY: {"1": 1},
        })
        with _with_services(cache_obj, pairs=[(1, "10.0.0.1")]) as services:
            services.devices.maintenance_device_ids.return_value = {1}
            with mock.patch.object(services, "ping_many", return_value=[{"up": False, "ms": None}]), \
                    mock.patch.object(services, "_setting_on", return_value=True):
                services.ping_devices({1})
            self.assertEqual(cache_obj.data[LATEST_KEY]["1"], {"up": False, "ms": None})
            self.assertEqual(cache_obj.data.get(EVENT_SEQ_KEY, 0), 0)
            self.assertEqual(cache_obj.data.get(EVENTS_KEY, []), [])
            state = services.offline_notification_state()
            self.assertIsNone(state["notice"])

    def test_device_uptime_summary_calculates_sla_latency_and_mttr(self):
        from datetime import date, datetime, timedelta, timezone
        from domain.monitoring import rules
        now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
        today = date(2026, 12, 13)
        day_rows = [
            {"day": today - timedelta(days=2), "checks": 100, "up_checks": 100, "rtt_sum": 400.0, "rtt_count": 100, "max_ms": 8.0},
            {"day": today - timedelta(days=1), "checks": 100, "up_checks": 98, "rtt_sum": 490.0, "rtt_count": 98, "max_ms": 21.5},
            {"day": today, "checks": 50, "up_checks": 50, "rtt_sum": 250.0, "rtt_count": 50, "max_ms": 11.0},
        ]
        outages = [
            {"started_at": now - timedelta(days=1, minutes=20), "ended_at": now - timedelta(days=1, minutes=8),
             "duration_s": 720, "source": "monitor", "maintenance": False},
            {"started_at": now - timedelta(hours=2), "ended_at": now - timedelta(hours=1),
             "duration_s": 3600, "source": "monitor", "maintenance": True},
        ]
        summary = rules.device_uptime_summary(day_rows, outages, window_days=7, today=today, now=now)
        self.assertEqual(summary["days"], 7)
        self.assertEqual(len(summary["series"]), 7)
        self.assertEqual(summary["uptime_pct"], 99.2)
        self.assertEqual((summary["avg_ms"], summary["max_ms"]), (4.6, 21.5))
        self.assertEqual((summary["outage_count"], summary["maintenance_outages"]), (1, 1))
        self.assertEqual((summary["total_down_s"], summary["mttr_s"]), (720, 720))


if __name__ == "__main__":
    unittest.main()
