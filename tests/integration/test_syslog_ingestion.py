"""Syslog receiver -> PostgreSQL storage; no sockets, real-device traffic, or production databases."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter
from unittest.mock import patch

from django.db import DatabaseError, connection, connections
from django.test import TestCase, TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from domain.commandlog.sessions import assemble
from infrastructure.commandlog import services, syslog_receiver
from infrastructure.commandlog.models import (CommandEvent, HardwareAlarm, ReceiverState, SyslogLoss,
                                              SyslogSource, SyslogSpoolCheckpoint)
from infrastructure.commandlog.syslog_spool import DurableSpool
from infrastructure.commandlog.store import DjangoSessionLogStore
from infrastructure.radius.models import AuditLog, Nas


DEVICE = "192.0.2.1"
ORDINARY = b"<30>Nov 23 10:41:05 router interface ether3 link up"
LOGIN = b"<30>Nov 23 10:41:05 router system,info,account user alice logged in from 10.0.0.5 via ssh"
LOGOUT = b"<30>Nov 23 10:41:05 router system,info,account user alice logged out from 10.0.0.5 via ssh"


class CounterWriteTests(TestCase):
    def test_thousand_sources_insert_and_update_with_four_queries(self):
        before = timezone.now()
        initial = {f"10.1.{i // 256}.{i % 256}": {
            "received": 7, "recognized": 2, "sample": "unparsed token=sensitive",
            "hostname": f"source-{i}",
        } for i in range(1000)}
        increments = {ip: {"received": 3, "recognized": 1} for ip in initial}
        # The independent NAS label lookup is exercised separately; isolate the
        # counter write measurement from first-time device naming.
        with patch.object(services, "_named", set()), patch.object(services.radius, "name_nas_batch_from_syslog"):
            for stats, moment in ((initial, before), (increments, before + timedelta(seconds=10))):
                start = perf_counter()
                with CaptureQueriesContext(connection) as queries:
                    services.record([], stats, now=moment)
                print(f"counter batch {len(stats)} devices: {len(queries)} SQL statements, {perf_counter()-start:.3f}s")
                self.assertEqual(len([q for q in queries.captured_queries if "INSERT INTO" in q["sql"]]), 2)
                self.assertLessEqual(len(queries), 4)  # two upserts plus transaction/savepoint
        self.assertEqual(SyslogSource.objects.count(), 1000)
        self.assertEqual(SyslogSource.objects.filter(received=10, recognized=3, first_seen=before,
                                                     last_seen=before + timedelta(seconds=10)).count(), 1000)
        sample = SyslogSource.objects.get(ip="10.1.0.0")
        self.assertEqual(sample.hostname, "source-0")
        self.assertNotIn("sensitive", sample.last_unrecognized)
        self.assertTrue(sample.last_unrecognized)

    def test_new_sample_hostname_and_older_batch_order(self):
        now = timezone.now()
        with patch.object(services, "_named", set()), patch.object(services.radius, "name_nas_batch_from_syslog"):
            services.record([], {DEVICE: {"received": 1, "recognized": 0, "sample": "old", "hostname": "a"}}, now=now)
            services.record([], {DEVICE: {"received": 2, "recognized": 1, "sample": "new", "hostname": "b"}},
                            now=now + timedelta(seconds=3))
            services.record([], {DEVICE: {"received": 4, "recognized": 2}}, now=now + timedelta(seconds=1))
        row = SyslogSource.objects.get(ip=DEVICE)
        self.assertEqual((row.received, row.recognized, row.last_unrecognized, row.hostname), (7, 3, "new", "b"))
        self.assertEqual(row.first_seen, now)
        self.assertEqual(row.last_seen, now + timedelta(seconds=3))


class CounterConcurrencyTests(TransactionTestCase):
    def test_concurrent_inserts_and_increments_are_atomic(self):
        ready = Barrier(2)

        def writer():
            try:
                ready.wait(timeout=5)
                for _ in range(8):
                    services.record([], {DEVICE: {"received": 3, "recognized": 2}})
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(writer) for _ in range(2)]
            for future in futures:
                future.result(timeout=20)
        row = SyslogSource.objects.get(ip=DEVICE)
        self.assertEqual((row.received, row.recognized), (48, 32))


class ReceiverPersistenceTests(TestCase):
    def receiver(self, **kwargs):
        r = syslog_receiver.Receiver(**kwargs)
        r.exact = {DEVICE: "mikrotik"}
        return r

    def flush(self, r):
        with patch.object(services, "_named", set()), patch.object(services.radius, "name_nas_batch_from_syslog"), \
                patch.object(syslog_receiver.connections, "close_all"):
            self.assertTrue(r.flush(beat=True))

    def test_burst_and_rapid_relogin_reach_database_and_report(self):
        r = self.receiver()
        at = timezone.now() - timedelta(seconds=10)
        with patch.object(syslog_receiver.time, "monotonic", return_value=20.0):
            for _ in range(1000):
                r.handle(ORDINARY, DEVICE, tcp=True)
            for offset, line in enumerate((LOGIN, LOGOUT, LOGIN, LOGOUT)):
                with patch.object(syslog_receiver.timezone, "now", return_value=at + timedelta(seconds=offset)):
                    r.handle(line, DEVICE, tcp=True)
        self.assertEqual(r.dropped, 0)
        self.assertEqual(r.stats[DEVICE]["received"], 1004)
        self.flush(r)
        self.assertEqual(list(CommandEvent.objects.order_by("received_at", "id").values_list("kind", flat=True)),
                         ["login", "logout", "login", "logout"])
        source = SyslogSource.objects.get(ip=DEVICE)
        self.assertEqual((source.received, source.recognized), (1004, 4))
        self.assertEqual(ReceiverState.objects.get(pk=1).dropped, 0)
        since = at - timedelta(seconds=1)
        events, truncated = DjangoSessionLogStore().session_events(since, None, "", "", 100)
        self.assertFalse(truncated)
        _, totals = assemble(events, since, timezone.now())
        self.assertEqual(totals["sessions"], 2)

    def test_overload_reserve_and_observable_skipped_classification(self):
        r = self.receiver(rate_limit=1)
        with patch.object(syslog_receiver.time, "monotonic", return_value=10.0), \
                patch.object(syslog_receiver, "PRIORITY_CHECKS_PER_SECOND", 3):
            for msg in (ORDINARY, ORDINARY, LOGIN, LOGOUT, ORDINARY, ORDINARY):
                r.handle(msg, DEVICE, tcp=True)
        self.assertEqual(r.stats[DEVICE]["received"], 6)
        self.assertEqual(r.stats[DEVICE]["recognized"], 2)
        self.assertEqual(r.dropped, 2)
        self.flush(r)
        self.assertEqual(ReceiverState.objects.get(pk=1).dropped, 2)
        source = SyslogSource.objects.get(ip=DEVICE)
        self.assertEqual((source.received, source.recognized), (6, 2))

    def test_disabled_per_device_limit_still_counts_every_message(self):
        r = self.receiver(rate_limit=0)
        with patch.object(syslog_receiver.time, "monotonic", return_value=10.0):
            for _ in range(2500):
                r.handle(ORDINARY, DEVICE, tcp=True)
        self.assertEqual(r.stats[DEVICE]["received"], 2500)
        self.assertEqual(r.dropped, 0)


class BatchNasNamingTests(TestCase):
    databases = {"default", "radius"}

    def test_first_time_nas_names_are_batched_without_overwriting_typed_names(self):
        # FreeRADIUS's nas table is externally managed, but this test uses a
        # disposable test DB temporary table with the same relevant columns.
        radius_db = connections["radius"]
        with radius_db.cursor() as cursor:
            cursor.execute("""CREATE TEMP TABLE nas (
                id bigserial PRIMARY KEY, nasname varchar(128) NOT NULL,
                shortname varchar(32) NOT NULL
            ) ON COMMIT DROP""")
            cursor.execute("""INSERT INTO nas (nasname, shortname)
                SELECT '10.1.' || (n / 256)::text || '.' || (n % 256)::text,
                    CASE WHEN n = 999 THEN 'manual-name' WHEN n % 2 = 0 THEN '' ELSE
                        '10.1.' || (n / 256)::text || '.' || (n % 256)::text END
                FROM generate_series(0, 999) n""")
        stats = {f"10.1.{i // 256}.{i % 256}": {
            "received": 1, "recognized": 0, "hostname": f"router-{i}",
        } for i in range(1000)}
        with patch.object(services, "_named", set()), patch.object(services, "_radius_retry_at", 0.0):
            with CaptureQueriesContext(connection) as default_queries, CaptureQueriesContext(radius_db) as radius_queries:
                services.record([], stats)
            print(f"1000 first-time names + counters: {len(default_queries)} default + {len(radius_queries)} RADIUS SQL statements")
            self.assertLessEqual(len(default_queries), 4)
            self.assertLessEqual(len(radius_queries), 8)
            self.assertEqual(Nas.objects.using("radius").filter(shortname__startswith="router-").count(), 999)
            self.assertTrue(Nas.objects.using("radius").filter(shortname="manual-name").exists())
            self.assertEqual(AuditLog.objects.using("radius").filter(action="nas.name").count(), 999)
            # A subsequent flush only increments counters: cached name offers don't
            # repeat the database writes or audits.
            with CaptureQueriesContext(radius_db) as repeat_queries:
                services.record([], stats)
            self.assertEqual(len(repeat_queries), 0)
        self.assertEqual(SyslogSource.objects.filter(received=2).count(), 1000)


class ReceiverSocketTests(TestCase):
    def test_dual_stack_udp_tcp_preserve_nas_allowlist(self):
        import socket

        if not socket.has_ipv6:
            self.skipTest("IPv6 unavailable")
        r = syslog_receiver.Receiver(port=0)
        try:
            r.bind()
            if r.host != "::":
                self.skipTest("IPv6 unavailable on this host")
            self.assertIsNotNone(r.listener)
            self.assertEqual(r.sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY), 0)
            self.assertEqual(r.listener.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY), 0)
            self.assertEqual(r.sock.getsockname()[1], r.listener.getsockname()[1])
            r.exact = {"127.0.0.1":"mikrotik", "::1":"mikrotik"}
            for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
                with socket.socket(family, socket.SOCK_DGRAM) as udp:
                    udp.sendto(ORDINARY, (address, r.port))
                r.read_udp()
                with socket.socket(family, socket.SOCK_STREAM) as tcp:
                    tcp.settimeout(2)
                    tcp.connect((address, r.port))
                    r.accept()
                    self.assertEqual(len(r.conns), 1)
                    conn = next(iter(r.conns))
                    tcp.sendall(ORDINARY + b"\n")
                    r.receive(conn)
                    r.drop(conn)
            self.assertEqual(r.stats["127.0.0.1"]["received"], 2)
            self.assertEqual(r.stats["::1"]["received"], 2)
            r.handle(ORDINARY, "2001:db8::77")
            self.assertEqual(r.rejected, 1)
            self.assertNotIn("2001:db8::77", r.stats)
        finally:
            for conn in list(r.conns): r.drop(conn)
            for sock in (r.sock, r.listener):
                if sock is not None: sock.close()

    def test_explicit_ipv4_bind_is_preserved(self):
        import socket
        r = syslog_receiver.Receiver(host="127.0.0.1", port=0, udp=False)
        try:
            r.bind()
            self.assertIsNone(r.sock)
            self.assertEqual(r.listener.family, socket.AF_INET)
            self.assertEqual(r.listener.getsockname()[0], "127.0.0.1")
        finally:
            if r.listener is not None: r.listener.close()


class DurableReceiverTests(TransactionTestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "spool"
        self.capacity = 16 * 1024 * 1024
        # Real PostgreSQL commits (including replay after local restart),
        # isolated from external notification and RADIUS side effects.
        self.name_sources = self.enterContext(patch.object(services, "_name_sources"))
        self.send_alarms = self.enterContext(patch.object(services, "_send_alarm_alerts"))

    def receiver(self, spool):
        r = syslog_receiver.Receiver(spool=spool)
        r.exact = {DEVICE: "mikrotik", "192.0.2.2": "cisco"}
        return r

    def test_db_outage_and_restart_replay_rapid_login_logout_in_order(self):
        with DurableSpool(self.path, self.capacity) as spool:
            receiver = self.receiver(spool)
            receiver.handle(LOGIN, DEVICE, tcp=True)
            receiver.handle(LOGOUT, DEVICE, tcp=True)
            with patch.object(services, "record_spooled_batch", side_effect=DatabaseError("test outage")), \
                    patch.object(syslog_receiver.connections, "close_all"), self.assertLogs("dbms", "WARNING"):
                self.assertFalse(receiver.flush(beat=True))
            self.assertTrue(spool.has_pending())
            self.assertEqual(receiver.events, [])
            self.assertEqual(CommandEvent.objects.count(), 0)
            # DB backoff must not stop local checkpointing.
            receiver.handle(LOGIN, DEVICE, tcp=True)
            receiver.handle(LOGOUT, DEVICE, tcp=True)
            receiver.handle(ORDINARY, DEVICE, tcp=True)
            self.assertTrue(receiver.checkpoint(force=True))
            stream = spool.stream
        # Restart before PostgreSQL is available; all checkpointed data stays.
        with DurableSpool(self.path, self.capacity) as restarted:
            self.assertEqual(restarted.stream, stream)
            receiver = self.receiver(restarted)
            with patch.object(syslog_receiver.connections, "close_all"):
                self.assertTrue(receiver.flush(beat=True))
            self.assertFalse(restarted.has_pending())
        self.assertEqual(list(CommandEvent.objects.order_by("received_at", "id").values_list("kind", flat=True)),
                         ["login", "logout", "login", "logout"])
        source = SyslogSource.objects.get(ip=DEVICE)
        self.assertEqual((source.received, source.recognized), (5, 4))
        self.assertGreater(SyslogSpoolCheckpoint.objects.get(stream=stream).sequence, 0)

    def test_db_commit_before_local_ack_is_idempotent_for_all_records(self):
        alarm = b"<185>Dec 18 10:00:00 rtr %IOSXE_PEM-3-PEMFAIL: The PEM in slot P0 failed"
        with DurableSpool(self.path, self.capacity) as spool:
            receiver = self.receiver(spool)
            receiver.handle(LOGIN, DEVICE, tcp=True)
            receiver.handle(alarm, "192.0.2.2", tcp=True)
            receiver.handle(alarm, "192.0.2.2", tcp=True)
            receiver.handle(ORDINARY, "192.0.2.9")  # rejected source
            receiver.dropped = 3
            self.assertTrue(receiver.checkpoint(force=True))
            seq, batch = spool.peek()
            stream = spool.stream
            # Stop after the database commit, before the spool delete.
            self.assertTrue(services.record_spooled_batch(stream, seq, batch, 514))
            self.assertEqual(HardwareAlarm.objects.get().count, 2)
            self.assertEqual(ReceiverState.objects.get(pk=1).dropped, 3)
            self.assertTrue(spool.has_pending())
            self.name_sources.assert_called_once()
            self.send_alarms.assert_called_once()
            # Close the committed database connection too, not just SQLite.
            connections.close_all()
        with DurableSpool(self.path, self.capacity) as restarted:
            with patch.object(syslog_receiver.connections, "close_all"):
                self.assertTrue(self.receiver(restarted).flush(beat=True))
            self.assertFalse(restarted.has_pending())
        self.assertEqual(CommandEvent.objects.count(), 1)
        self.assertEqual(HardwareAlarm.objects.get().count, 2)
        self.assertEqual(SyslogSource.objects.get(ip=DEVICE).received, 1)
        self.assertEqual(SyslogSource.objects.get(ip="192.0.2.2").received, 2)
        state = ReceiverState.objects.get(pk=1)
        self.assertEqual((state.rejected, state.dropped), (1, 3))
        self.assertEqual(SyslogLoss.objects.count(), 1)
        self.assertEqual(SyslogSpoolCheckpoint.objects.get(stream=stream).sequence, seq)
        self.name_sources.assert_called_once()
        self.send_alarms.assert_called_once()
        with self.assertRaises(DatabaseError):
            services.record_spooled_batch(stream, seq + 2, batch, 514)
        self.assertEqual(SyslogSpoolCheckpoint.objects.get(stream=stream).sequence, seq)

    def test_failed_transaction_does_not_advance_receipt_or_partially_apply(self):
        with DurableSpool(self.path, self.capacity) as spool:
            receiver = self.receiver(spool)
            receiver.handle(LOGIN, DEVICE, tcp=True)
            self.assertTrue(receiver.checkpoint(force=True))
            seq, batch = spool.peek()
            with patch.object(services, "heartbeat", side_effect=DatabaseError("simulated write failure")):
                with self.assertRaises(DatabaseError):
                    services.record_spooled_batch(spool.stream, seq, batch, 514)
            self.assertEqual(CommandEvent.objects.count(), 0)
            self.assertEqual(SyslogSource.objects.count(), 0)
            self.assertFalse(SyslogSpoolCheckpoint.objects.filter(stream=spool.stream).exists())
            self.assertTrue(spool.has_pending())
            with patch.object(syslog_receiver.connections, "close_all"):
                self.assertTrue(receiver.flush(beat=True))
            self.assertFalse(spool.has_pending())
        self.assertEqual(CommandEvent.objects.count(), 1)
        self.assertEqual(SyslogSource.objects.get(ip=DEVICE).received, 1)
