"""In-memory administrative and receiver tests. No listener, real hashes, keys or databases."""
import os
import sys
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest import mock

from application.radius.use_cases import RadiusUseCases
from domain.commandlog.rules import parse_allowed
from domain.shared.errors import Unavailable
from tests.unit.shared.test_offline_guards import isolated


class RadiusTests(unittest.TestCase):
    def setUp(self):
        self.admin = isolated("infrastructure.radius.services", "django.conf", "django.db", "django.db.models",
                              "infrastructure.radius.repositories", "infrastructure.radius.selectors",
                              "infrastructure.radius.models", "core.nthash", "core.sha512crypt")
        self.admin.nt_hash = mock.Mock(return_value=mock.sentinel.nt)
        self.admin.sha512_crypt = mock.Mock(return_value=mock.sentinel.pap)

    def test_pap_then_mikrotik_mschap_password_attribute_dispatch(self):
        service = self.admin
        service._set_password("fixture", mock.sentinel.input)
        service.nt_hash.assert_called_once_with(mock.sentinel.input)
        service.sha512_crypt.assert_called_once_with(mock.sentinel.input)
        self.assertEqual(service.RadCheck.objects.create.call_args_list, [
            mock.call(username="fixture", attribute="Crypt-Password", op=":=", value=mock.sentinel.pap),
            mock.call(username="fixture", attribute="NT-Password", op=":=", value=mock.sentinel.nt)])

    def test_secret_access_stops_before_read_if_audit_fails(self):
        directory = mock.Mock()
        device = directory.get_nas.return_value
        device.nasname = "fixture"
        secret = mock.PropertyMock(return_value=mock.sentinel.response)
        type(device).secret = secret
        use_cases = RadiusUseCases(directory, self.admin, None)
        create = self.admin.AuditLog.objects.create
        create.side_effect = RuntimeError("database details")
        with self.assertLogs("dbms", "ERROR") as captured, self.assertRaises(Unavailable):
            use_cases.nas_secret("admin", None, 1)
        self.assertNotIn("database details", str(captured.output))
        secret.assert_not_called()
        create.side_effect = None
        self.assertIs(use_cases.nas_secret("admin", None, 1), mock.sentinel.response)
        self.assertEqual(create.call_args.kwargs["action"], "nas.secret.view")

    def test_completed_action_logs_audit_failure_without_replaying_it(self):
        self.admin.AuditLog.objects.create.side_effect = RuntimeError("database details")
        with self.assertLogs("dbms", "ERROR") as captured:
            self.admin.audit("admin", "nas.update", "fixture")
        self.assertIn("nas.update", str(captured.output))
        self.assertNotIn("database details", str(captured.output))


class SyslogTests(unittest.TestCase):
    def setUp(self):
        self.module = isolated("infrastructure.commandlog.syslog_receiver", "django.db", "django.utils",
                               "infrastructure.commandlog.selectors", "infrastructure.commandlog.services")
        self.module.selectors = mock.Mock()
        self.module.services = mock.Mock()
        self.module.selectors.allowed_sources.return_value = parse_allowed([
            ("192.0.2.0/24", "network"), ("192.0.2.1/32", "mikrotik"), ("2001:db8::1/128", "cisco")])

    def test_exact_mode_refuses_ranges_and_refresh_invalidates_cache(self):
        receiver = self.module.Receiver()
        self.assertEqual(receiver.refresh(), 3)
        self.assertEqual(receiver.vendor_of("192.0.2.2"), "network")
        receiver.exact_only = True
        self.assertEqual(receiver.refresh(), 2)
        self.assertIsNone(receiver.vendor_of("192.0.2.2"))
        self.assertEqual(receiver.vendor_of("192.0.2.1"), "mikrotik")
        self.assertEqual(receiver.vendor_of("2001:db8::1"), "cisco")

    def test_tcp_only_discards_datagrams_before_parsing(self):
        receiver = self.module.Receiver(udp=False)
        receiver.refresh()
        receiver.handle(b"fixture", "192.0.2.1")
        self.assertEqual((receiver.dropped, receiver.events, receiver.stats), (1, [], {}))

    def test_command_flags_validated_before_mock_binding(self):
        base = SimpleNamespace(BaseCommand=object, CommandError=ValueError)
        module = "infrastructure.commandlog.syslog_receiver"
        with mock.patch.dict(sys.modules, {"django.core.management.base": base, module: self.module}):
            cmd = isolated("core.management.commands.syslog_receive")
        cmd.signal = mock.Mock()
        cmd.Receiver = mock.Mock()
        cmd.DurableSpool = mock.Mock()
        cmd.settings = SimpleNamespace(DATA_DIR=Path("/unused"))
        cmd._tcp_capacity = mock.Mock(return_value=4000)
        obj = cmd.Command()
        obj.stdout = mock.Mock()
        obj.stderr = mock.Mock()
        with mock.patch.dict(os.environ, {"DBMS_SYSLOG_UDP": "off", "DBMS_SYSLOG_EXACT_ONLY": "1",
                                          "DBMS_SYSLOG_SPOOL_MIB": "16"}):
            obj.handle(host="fixture", port=514)
            self.assertIs(cmd.Receiver.call_args.kwargs["udp"], False)
            self.assertIs(cmd.Receiver.call_args.kwargs["exact_only"], True)
            cmd.DurableSpool.assert_called_once_with(Path("/unused/syslog-spool"), 16 * 1024 * 1024)
            cmd.DurableSpool.return_value.close.assert_called_once()
            os.environ["DBMS_SYSLOG_UDP"] = "invalid"
            with self.assertRaises(ValueError):
                obj.handle(host="fixture", port=514)
            cmd.Receiver.assert_called_once()


    def test_synthetic_thirty_thousand_tcp_admissions_and_source_counters(self):
        # No sockets or actual file descriptors: test the receiver's accounting
        # and admission logic at the target scale, not kernel or wire throughput.
        import ipaddress
        from time import perf_counter

        class Conn:
            def __init__(self):
                self.closed = False

            def setblocking(self, *_):
                pass

            def setsockopt(self, *_):
                pass

            def close(self):
                self.closed = True

        class Listener:
            def __init__(self, rows):
                self.rows = iter(rows)

            def accept(self):
                return next(self.rows)

        count = 30000
        ips = [str(ipaddress.IPv6Address(int(ipaddress.IPv6Address("2001:db8::1")) + i)) for i in range(count + 1)]
        receiver = self.module.Receiver(tcp_total=count, stats_sources=count)
        receiver.exact = dict.fromkeys(ips, "cisco")
        rows = [(Conn(), (ip, 514)) for ip in ips]
        receiver.listener = Listener(rows)
        start = perf_counter()
        for _ in rows:
            receiver.accept()
        self.assertEqual(len(receiver.conns), count)
        self.assertTrue(rows[-1][0].closed)
        self.assertEqual(receiver.dropped, 1)
        receiver.drop(rows[0][0])
        self.assertNotIn(ips[0], receiver.connection_counts)
        print(f"synthetic TCP admission: {count} fake connections in {perf_counter()-start:.3f}s")
        receiver.alarms_on = False
        with mock.patch.object(self.module.syslog_parsers, "hostname", lambda *_: ""), \
                mock.patch.object(self.module.syslog_parsers, "parse", lambda *_: None), \
                mock.patch.object(self.module.time, "monotonic", return_value=10):
            start = perf_counter()
            for ip in ips:
                receiver.handle(b"fixture", ip, tcp=True)
        self.assertEqual(len(receiver.stats), count)
        self.assertEqual(sum(x["received"] for x in receiver.stats.values()), count)
        self.assertEqual(receiver.dropped, 2)
        print(f"synthetic source counters: {count} sources in {perf_counter()-start:.3f}s")

    def test_durable_spool_full_keeps_fifo_and_counts_new_overflow(self):
        from infrastructure.commandlog.syslog_spool import SpoolFull

        spool = mock.Mock()
        spool.append.side_effect = SpoolFull("test full")
        receiver = self.module.Receiver(spool=spool)
        receiver.events = [{"n": n} for n in range(5)]
        receiver.alarms = [{"n": n} for n in range(3)]
        with mock.patch.object(self.module, "MAX_PENDING", 2), self.assertLogs("dbms", "ERROR"):
            self.assertFalse(receiver.checkpoint(force=True))
        self.assertEqual(receiver.events, [{"n": 0}, {"n": 1}])
        self.assertEqual(receiver.alarms, [{"n": 0}, {"n": 1}])
        spool.note_loss.assert_called_once_with(rejected=0, rejected_ip="", dropped=4)
        self.assertEqual(receiver.dropped, 0)  # reserved durably until capacity frees up


    def test_incomplete_frame_budget_and_udp_identity_limit_fail_closed(self):
        receiver = self.module.Receiver()
        receiver.exact = {"192.0.2.1": "cisco", "192.0.2.2": "cisco", "192.0.2.3": "cisco"}
        a, b = mock.Mock(), mock.Mock()
        receiver.conns = {a: {"ip": "192.0.2.1", "buf": b"", "seen": 1},
                          b: {"ip": "192.0.2.2", "buf": b"", "seen": 1}}
        receiver.connection_counts.update(("192.0.2.1", "192.0.2.2"))
        with mock.patch.object(self.module, "TCP_BUFFER_BYTES", 10):
            receiver.feed(receiver.conns[a], b"<13>abc", a)
            self.assertEqual(receiver.buffered_bytes, 7)
            receiver.feed(receiver.conns[b], b"<13>xyz", b)
            b.close.assert_called_once()
            self.assertNotIn(b, receiver.conns)
            self.assertEqual(receiver.buffered_bytes, 7)
            receiver.drop(a)
            self.assertEqual(receiver.buffered_bytes, 0)
        with mock.patch.object(self.module, "TCP_RECENT_LIMIT", 1), self.assertLogs("dbms", "ERROR"):
            receiver._remember_tcp("192.0.2.1")
            receiver._remember_tcp("192.0.2.2")
        self.assertEqual(len(receiver.tcp_devices), 1)
        before = receiver.dropped
        receiver.handle(b"fixture", "192.0.2.3")
        self.assertEqual(receiver.dropped, before + 1)
        self.assertEqual(receiver.stats, {})

    def test_explicit_tcp_capacity_requires_fd_headroom(self):
        try:
            import resource
        except ImportError:
            self.skipTest("POSIX fd limits unavailable")
        base = SimpleNamespace(BaseCommand=object, CommandError=ValueError)
        module = "infrastructure.commandlog.syslog_receiver"
        with mock.patch.dict(sys.modules, {"django.core.management.base": base, module: self.module}):
            cmd = isolated("core.management.commands.syslog_receive")
        with mock.patch.dict(os.environ, {"DBMS_SYSLOG_TCP_TOTAL": "30000"}), \
                mock.patch.object(resource, "getrlimit", return_value=(8192, 8192)):
            with self.assertRaises(ValueError):
                cmd._tcp_capacity(lambda _: None)
        with mock.patch.dict(os.environ, {"DBMS_SYSLOG_TCP_TOTAL": "30000"}), \
                mock.patch.object(resource, "getrlimit", return_value=(40000, 40000)):
            self.assertEqual(cmd._tcp_capacity(lambda _: None), 30000)
