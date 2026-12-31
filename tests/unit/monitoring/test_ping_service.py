"""Monitoring ping service: fast live probes, Linux -n flag, and 2-strike cache synchronization."""
from contextlib import contextmanager, nullcontext
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from infrastructure.monitoring.cache_keys import (
    EVENTS_KEY,
    FAILS_KEY,
    LATEST_KEY,
)


class FakeCache:
    lock = staticmethod(nullcontext)

    def __init__(self, initial=None):
        self.data = dict(initial or {})

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, timeout=None):
        self.data[key] = value

    def delete(self, *keys):
        for k in keys:
            self.data.pop(k, None)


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
    devices_mod = mock.MagicMock()
    devices_mod.id_ip_pairs.return_value = list(pairs)
    netguard_mod = mock.MagicMock()
    netguard_mod.resolve_ping_target.side_effect = lambda ip, **kwargs: ip

    fake = {
        "django": mock.MagicMock(),
        "django.conf": django_conf,
        "django.db": mock.MagicMock(),
        "django.core": mock.MagicMock(),
        "infrastructure.monitoring.ping_state": SimpleNamespace(ping_cache=cache_obj),
        "django.utils": mock.MagicMock(),
        "infrastructure.devices": mock.MagicMock(queries=devices_mod),
        "infrastructure.devices.queries": devices_mod,
        "infrastructure.monitoring.models": mock.MagicMock(),
        "infrastructure.scheduling.selectors": SimpleNamespace(get_setting=lambda key: "1"),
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
                            pairs=[(1, "10.0.0.1"), (2, "10.0.0.2")]) as services, \
                mock.patch.object(services, "LIVE_PING_TTL", 0):
            first = [{"up": False, "ms": None}, {"up": True, "ms": 1.5}]
            with mock.patch.object(services, "ping_many", return_value=first) as pm:
                out1 = services.ping_devices({1, 2})
            pm.assert_called_once_with(["10.0.0.1", "10.0.0.2"], recheck=False, timeout_ms=1500, attempts=1)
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
        with _with_services(cache_obj, pairs=[(1, "10.0.0.1")]) as services, \
                mock.patch.object(services, "LIVE_PING_TTL", 0):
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
        with _with_services(cache_obj, pairs=[(1, "10.0.0.1")]) as services, \
                mock.patch.object(services, "LIVE_PING_TTL", 0):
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

    def test_failed_maintenance_read_retries_down_and_recovery_once_in_order(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}}, FAILS_KEY: {"1": 1}})
        with _with_services(cache) as s, mock.patch.object(s, "_setting_on", return_value=True), \
                mock.patch("core.alerts.send_alert") as alert:
            s.devices.maintenance_ids.side_effect = [RuntimeError(), RuntimeError(), set()]
            s._merge_live_ping_cache({"1": {"up": False}})
            self.assertFalse(cache.get(LATEST_KEY)["1"]["up"])
            s._merge_live_ping_cache({"1": {"up": True}})
            self.assertFalse(cache.get(EVENTS_KEY))
            alert.assert_not_called()
            for _ in range(3):
                s._merge_live_ping_cache({"1": {"up": True}})
            events = cache.get(EVENTS_KEY) or []
            self.assertEqual([(e["kind"], e["seq"]) for e in events], [("down", 1), ("up", 2)])
            self.assertIsNotNone(events[1]["down_s"])
            self.assertEqual([c.kwargs["dedup_key"] for c in alert.call_args_list], ["ping:down:1", "ping:up:1"])

    def test_scheduled_retry_checks_maintenance_again_and_suppresses_muted(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}, "2": {"up": True}}, FAILS_KEY: {"1": 1, "2": 1}})
        with _with_services(cache, pairs=[(1, "192.0.2.1"), (2, "192.0.2.2")]) as s, \
                mock.patch.object(s, "_setting_on", return_value=True), mock.patch("core.alerts.send_alert") as alert, \
                mock.patch.object(s, "ping_many", return_value=[{"up": False}, {"up": False}]):
            s.devices.maintenance_ids.side_effect = [RuntimeError(), {2}]
            s.ping_monitor_tick()
            alert.assert_not_called()
            s.ping_monitor_tick()
            s._merge_live_ping_cache({"1": {"up": False}})
            self.assertEqual([e["id"] for e in cache.get(EVENTS_KEY)], ["1"])
            alert.assert_called_once()

    def test_alert_admission_retry_does_not_republish_bell_or_repeat_accepted_alert(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}, "2": {"up": True}}, FAILS_KEY: {"1": 1, "2": 1}})
        with _with_services(cache) as s, mock.patch.object(s, "_setting_on", return_value=True), \
                mock.patch("core.alerts.send_alert", side_effect=[True, False, RuntimeError(), True]) as alert:
            s.devices.maintenance_ids.return_value = set()
            for _ in range(5):
                s._merge_live_ping_cache({"1": {"up": False}, "2": {"up": False}})
            self.assertEqual([e["seq"] for e in cache.get(EVENTS_KEY)], [1, 2])
            self.assertEqual([c.kwargs["dedup_key"] for c in alert.call_args_list],
                             ["ping:down:1", "ping:down:2", "ping:down:2", "ping:down:2"])

    def test_concurrent_live_and_scheduled_retry_publishes_once(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        cache = FakeCache({LATEST_KEY: {"1": {"up": True}}, FAILS_KEY: {"1": 1}})
        with _with_services(cache, pairs=[(1, "192.0.2.1")]) as s, \
                mock.patch.object(s, "_setting_on", return_value=True), mock.patch("core.alerts.send_alert") as alert:
            s.devices.maintenance_ids.side_effect = [TimeoutError(), set()]
            s._merge_live_ping_cache({"1": {"up": False}})
            gate = Barrier(2, timeout=5)

            def sweep(*args):
                gate.wait()
                return [{"up": False}]

            with mock.patch.object(s, "ping_many", side_effect=sweep), ThreadPoolExecutor(1) as pool:
                tick = pool.submit(s.ping_monitor_tick)
                gate.wait()
                s._merge_live_ping_cache({"1": {"up": False}})
                tick.result(timeout=5)
            self.assertEqual([e["kind"] for e in cache.get(EVENTS_KEY)], ["down"])
            alert.assert_called_once()

    def test_temporary_setting_failure_waits_for_explicit_enablement(self):
        for enabled in ("0", "1"):
            cache = FakeCache({LATEST_KEY: {"1": {"up": True}}, FAILS_KEY: {"1": 1}})
            settings = mock.MagicMock()
            settings.get_setting.side_effect = [TimeoutError(), enabled, "1"]
            with _with_services(cache) as s, mock.patch("core.alerts.send_alert") as alert, \
                    mock.patch.dict(sys.modules, {"infrastructure.scheduling.selectors": settings}):
                s.devices.maintenance_ids.return_value = set()
                s._merge_live_ping_cache({"1": {"up": False}})
                alert.assert_not_called()
                for _ in range(2):
                    s._merge_live_ping_cache({"1": {"up": False}})
                self.assertEqual(alert.call_count, int(enabled))
                self.assertEqual(len(cache.get(EVENTS_KEY) or []), int(enabled))

    def test_bell_cache_failure_retries_without_duplicate_publication(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}}, FAILS_KEY: {"1": 1}})
        save = cache.set

        def fail_after_write(key, value, timeout):
            save(key, value, timeout)
            if key == EVENTS_KEY:
                raise TimeoutError()

        with _with_services(cache) as s, mock.patch.object(s, "_setting_on", return_value=True), \
                mock.patch("core.alerts.send_alert") as alert:
            s.devices.maintenance_ids.return_value = set()
            with mock.patch.object(cache, "set", side_effect=fail_after_write):
                s._merge_live_ping_cache({"1": {"up": False}})
            for _ in range(2):
                s._merge_live_ping_cache({"1": {"up": False}})
            self.assertEqual([ev["seq"] for ev in cache.get(EVENTS_KEY)], [1])
            alert.assert_called_once()

    def test_rejected_alert_holds_recovery_but_not_other_devices(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}, "2": {"up": True}}, FAILS_KEY: {"1": 1, "2": 1}})
        with _with_services(cache) as s, mock.patch("core.alerts.send_alert", side_effect=[
                False, True, False, True, True]) as alert:
            s.devices.maintenance_ids.return_value = set()
            s._merge_live_ping_cache({"1": {"up": False}, "2": {"up": False}})
            s._merge_live_ping_cache({"1": {"up": True}})
            self.assertEqual(alert.call_count, 3)
            for _ in range(2):
                s._merge_live_ping_cache({"1": {"up": True}})
            self.assertEqual([e["seq"] for e in cache.get(EVENTS_KEY)], [1, 2, 3])
            self.assertEqual([c.kwargs["dedup_key"] for c in alert.call_args_list],
                             ["ping:down:1", "ping:down:2", "ping:down:1", "ping:down:1", "ping:up:1"])

    def test_zero_interval_does_not_merge_or_sweep_even_with_old_cache(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}}, FAILS_KEY: {"1": 1}})
        with _with_services(cache, ping_seconds=0, pairs=[(1, "192.0.2.1")]) as s, \
                mock.patch.object(s, "ping_many", return_value=[{"up": False}]) as probe, \
                mock.patch("core.alerts.send_alert") as alert:
            s._merge_live_ping_cache({"1": {"up": False}})
            s.ping_monitor_tick()
            probe.assert_not_called()
            self.assertTrue(cache.get(LATEST_KEY)["1"]["up"])
            alert.assert_not_called()

    def test_latest_cache_timeout_after_write_preserves_transition(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}}, FAILS_KEY: {"1": 1}})
        save = cache.set

        def timeout(key, value, ttl):
            save(key, value, ttl)
            if key == LATEST_KEY:
                raise TimeoutError()

        with _with_services(cache) as s, mock.patch("core.alerts.send_alert") as alert:
            s.devices.maintenance_ids.return_value = set()
            with mock.patch.object(cache, "set", side_effect=timeout):
                s._merge_live_ping_cache({"1": {"up": False}})
            s._merge_live_ping_cache({"1": {"up": True}})
            self.assertEqual([ev["kind"] for ev in cache.get(EVENTS_KEY)], ["down", "up"])
            self.assertEqual(alert.call_count, 2)

    def test_uncommitted_bell_entry_is_not_replayed_after_maintenance(self):
        from infrastructure.monitoring.cache_keys import EVENT_SEQ_KEY

        cache = FakeCache({LATEST_KEY: {"1": {"up": True}, "2": {"up": True}}, FAILS_KEY: {"1": 1, "2": 1}})
        save = cache.set

        def timeout(key, value, ttl):
            if key == EVENT_SEQ_KEY:
                raise TimeoutError()
            save(key, value, ttl)

        with _with_services(cache) as s, mock.patch("core.alerts.send_alert") as alert:
            s.devices.maintenance_ids.side_effect = [set(), {1}, set()]
            with mock.patch.object(cache, "set", side_effect=timeout):
                s._merge_live_ping_cache({"1": {"up": False}, "2": {"up": False}})
            s._merge_live_ping_cache({"1": {"up": False}})
            self.assertEqual([ev["id"] for ev in s.offline_notification_state()["events"]], ["2"])
            alert.assert_called_once()

    def test_ambiguous_latest_write_and_failed_readback_keep_transition(self):
        cache = FakeCache({LATEST_KEY: {"1": {"up": True}}, FAILS_KEY: {"1": 1}})
        save, get = cache.set, cache.get
        failed = False

        def timeout(key, value, ttl):
            nonlocal failed
            save(key, value, ttl)
            if key == LATEST_KEY:
                failed = True
                raise TimeoutError("write outcome unknown")

        def readback(key):
            if failed and key == LATEST_KEY:
                raise TimeoutError("readback unavailable")
            return get(key)

        with _with_services(cache) as s, mock.patch("core.alerts.send_alert", return_value=True) as alert:
            s.devices.maintenance_ids.return_value = set()
            with mock.patch.object(cache, "set", side_effect=timeout), mock.patch.object(cache, "get", side_effect=readback):
                s._merge_live_ping_cache({"1": {"up": False}})
            s._merge_live_ping_cache({"1": {"up": True}})
            self.assertEqual([ev["kind"] for ev in cache.get(EVENTS_KEY) or []], ["down", "up"])
            self.assertEqual(alert.call_count, 2)

    def test_backlog_over_fifty_keeps_all_bell_events(self):
        ids = [str(i) for i in range(1, 61)]
        cache = FakeCache({LATEST_KEY: {i: {"up": True} for i in ids}, FAILS_KEY: {i: 1 for i in ids}})
        with _with_services(cache) as s, mock.patch("core.alerts.send_alert", return_value=True) as alert:
            s.devices.maintenance_ids.side_effect = [TimeoutError(), set(), set()]
            s._merge_live_ping_cache({i: {"up": False} for i in ids})
            self.assertEqual(len(s._PENDING), 60)
            s._merge_live_ping_cache({"1": {"up": False}})
            state = s.offline_notification_state()
            self.assertEqual([ev["seq"] for ev in state["events"]], list(range(1, 61)))
            self.assertEqual(alert.call_count, 60)

    def test_ping_devices_deduplicates_rapid_multi_tab_probes(self):
        from infrastructure.monitoring.cache_keys import FAILS_KEY, LATEST_KEY
        cache_obj = FakeCache({
            LATEST_KEY: {"1": {"up": True, "ms": 1.0}, "2": {"up": True, "ms": 2.0}, "3": {"up": True, "ms": 3.0}},
            FAILS_KEY: {"1": 0, "2": 0, "3": 0},
        })
        now = [100.0]
        with _with_services(cache_obj, pairs=[(1, "10.0.0.1"), (2, "10.0.0.2"), (3, "10.0.0.3")]) as services, \
                mock.patch.object(services, "LIVE_PING_TTL", 3.5), \
                mock.patch.object(services.time, "monotonic", side_effect=lambda: now[0]):
            services.devices.id_ip_pairs.side_effect = lambda ids=(): [
                (i, f"10.0.0.{i}") for i in sorted(int(x) for x in ids)
            ]
            with mock.patch.object(services, "ping_many",
                                   return_value=[{"up": False, "ms": None}, {"up": True, "ms": 2.1}]) as pm:
                out1 = services.ping_devices({1, 2})
                # Second tab asks right away: must reuse cached result without another ICMP probe or strike-2 flip
                out2 = services.ping_devices({1, 2})
            pm.assert_called_once_with(["10.0.0.1", "10.0.0.2"], recheck=False, timeout_ms=1500, attempts=1)
            self.assertEqual(out1, out2)
            self.assertEqual(cache_obj.data[FAILS_KEY]["1"], 1)
            self.assertTrue(cache_obj.data[LATEST_KEY]["1"]["up"])

            # Asking for {1, 3} only probes uncached device 3
            with mock.patch.object(services, "ping_many", return_value=[{"up": True, "ms": 3.4}]) as pm2:
                out3 = services.ping_devices({1, 3})
            pm2.assert_called_once_with(["10.0.0.3"], recheck=False, timeout_ms=1500, attempts=1)
            self.assertEqual(out3, {"1": {"up": False, "ms": None}, "3": {"up": True, "ms": 3.4}})

            # After TTL expires, all requested devices are probed fresh
            now[0] = 104.0
            with mock.patch.object(services, "ping_many",
                                   return_value=[{"up": False, "ms": None}, {"up": True, "ms": 2.0}]) as pm3:
                services.ping_devices({1, 2})
            self.assertEqual(pm3.call_count, 1)
            self.assertEqual(cache_obj.data[FAILS_KEY]["1"], 2)
            self.assertFalse(cache_obj.data[LATEST_KEY]["1"]["up"])

    def test_group_a_ping_edge_cases_ipv6_caps_deleted_and_empty(self):
        from infrastructure.monitoring.cache_keys import DOWN_SINCE_KEY, FAILS_KEY, LATEST_KEY
        cache_obj = FakeCache({
            LATEST_KEY: {"1": {"up": True, "ms": 2.0}, "999": {"up": False, "ms": None}},
            FAILS_KEY: {"1": 2},
            DOWN_SINCE_KEY: {"1": 100.0, "999": 90.0},
        })
        with _with_services(cache_obj, pairs=[(1, "10.0.0.1")]) as services, \
                mock.patch.object(services, "LIVE_PING_TTL", 0):
            # Deleted device PK 999 omitted from offline_notification_state
            services.devices.device_names.return_value = [{"id": 1, "name": "core-sw", "ip": "10.0.0.1"}]
            with mock.patch.object(services, "_setting_on", return_value=True):
                state = services.offline_notification_state()
            self.assertIsNone(state["notice"])

            # Live failures cap FAILS_KEY at 2 instead of inflating unboundedly
            with mock.patch.object(services, "ping_many", return_value=[{"up": False, "ms": None}]):
                services.ping_devices({1})
            self.assertEqual(cache_obj.data[FAILS_KEY]["1"], 2)

            # _fping_many matches uppercase IPv6 against lowercase fping stdout
            proc = SimpleNamespace(stdout="2001:db8::1 is alive (1.20 ms)\n", stderr="", returncode=0)
            with mock.patch.object(services, "IS_WIN", False), \
                    mock.patch.object(services.shutil, "which", return_value="/usr/bin/fping"), \
                    mock.patch.object(services.subprocess, "run", return_value=proc):
                fping_out = services._fping_many(["2001:0DB8::1"], timeout_ms=1000, attempts=1)
            self.assertEqual(fping_out, [{"up": True, "ms": 1.2}])

            # ping_monitor_tick clears stale cache keys when device inventory is empty
            services.devices.id_ip_pairs.return_value = []
            services.ping_monitor_tick()
            for key in (LATEST_KEY, FAILS_KEY, DOWN_SINCE_KEY):
                self.assertNotIn(key, cache_obj.data)


if __name__ == "__main__":
    unittest.main()
