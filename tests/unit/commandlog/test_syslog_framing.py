"""Syslog over TCP (RFC 6587): both framings, partial reads and garbage."""
import unittest

from domain.commandlog.syslog_framing import MAX_FRAME, MAX_MESSAGE, FramingError, split_frames


class FramingTests(unittest.TestCase):
    def test_command_and_sample_redaction(self):
        from domain.commandlog.syslog_parsers import _event, redact_command
        for line in ('username lab secret 5 sensitive', 'snmp-server community sensitive ro',
                     '/user set password="sensitive words"', 'unparsed message token=sensitive',
                     'radius-server host 192.0.2.1 key sensitive', 'copy ftp://name:sensitive@example.test'):
            event = _event("cisco", "change", "lab", line)
            self.assertNotIn("sensitive", event["command"])
            self.assertEqual(redact_command(event["command"]), event["command"])
            self.assertNotIn("sensitive", redact_command(line, 500))
        self.assertEqual(redact_command("show interfaces"), "show interfaces")

    def test_octet_counting(self):
        frames, rest = split_frames(b"5 <13>a7 <13>b\nc")
        self.assertEqual((frames, rest), ([b"<13>a", b"<13>b\nc"], b""))

    def test_line_based_with_cr_and_nul(self):
        frames, rest = split_frames(b"<13>one\r\n<13>two\x00<13>thr")
        self.assertEqual((frames, rest), ([b"<13>one", b"<13>two"], b"<13>thr"))

    def test_partial_reads_wait_for_the_rest(self):
        frames, rest = split_frames(b"11 <13>hel")
        self.assertEqual((frames, rest), ([], b"11 <13>hel"))
        frames, rest = split_frames(rest + b"lo w")
        self.assertEqual((frames, rest), ([b"<13>hello w"], b""))
        self.assertEqual(split_frames(b"12"), ([], b"12"))

    def test_garbage_and_oversize_close_the_connection(self):
        for bad in (b"12x <13>", b"0 ", b"99999999999 x", f"{MAX_FRAME + 1} x".encode(),
                    b"<13>" + b"a" * (MAX_FRAME + 1)):
            with self.assertRaises(FramingError):
                split_frames(bad)

    def test_long_messages_are_cut(self):
        frames, _ = split_frames(b"<13>" + b"a" * (MAX_MESSAGE + 50) + b"\n")
        self.assertEqual(len(frames[0]), MAX_MESSAGE)

    def test_large_blank_chunks_and_mixed_framing(self):
        self.assertEqual(split_frames(b"\n" * 65536), ([], b""))
        self.assertEqual(split_frames(b"\x00" * 65536), ([], b""))
        frames, rest = split_frames(b"\n\x005 <13>a\r\n<13>b\x006 <13>cd")
        self.assertEqual((frames, rest), ([b"<13>a", b"<13>b", b"<13>cd"], b""))

    def test_digit_prefixed_iso_and_cisco_sequence_lines(self):
        iso_t = b"2026-12-18T10:00:00Z core-01 msg one\n"
        iso_sp = b"2026-12-18 10:00:00 core-01 msg two\n"
        seq = b"001234: *Dec 18 10:00:00: %SYS-5-CONFIG_I: Configured from console\n"
        frames, rest = split_frames(iso_t + iso_sp + seq + b"2026-12-18T10:00:01Z partial")
        self.assertEqual(
            frames,
            [
                b"2026-12-18T10:00:00Z core-01 msg one",
                b"2026-12-18 10:00:00 core-01 msg two",
                b"001234: *Dec 18 10:00:00: %SYS-5-CONFIG_I: Configured from console",
            ],
        )
        self.assertEqual(rest, b"2026-12-18T10:00:01Z partial")

    def test_partial_iso_separator_and_cisco_seq_without_space(self):
        self.assertEqual(split_frames(b"2026-12-20T"), ([], b"2026-12-20T"))
        self.assertEqual(split_frames(b"2026-12-20 "), ([], b"2026-12-20 "))
        frames, rest = split_frames(b"000042:*Nov 24 10:00:00: %SYS-5-CONFIG_I: ok\n")
        self.assertEqual(frames, [b"000042:*Nov 24 10:00:00: %SYS-5-CONFIG_I: ok"])
        self.assertEqual(rest, b"")

    def test_receiver_storm_alarm_bypass_tcp_ttl_and_alert_dedup(self):
        import os
        import sys
        import time
        from datetime import datetime, timezone
        from unittest import mock
        from core import alerts

        django_tz = mock.MagicMock()
        django_tz.now.side_effect = lambda: datetime.now(timezone.utc)
        fake_mods = {
            "django": mock.MagicMock(),
            "django.db": mock.MagicMock(Error=Exception),
            "django.utils": mock.MagicMock(timezone=django_tz),
            "infrastructure.commandlog.selectors": mock.MagicMock(),
            "infrastructure.commandlog.services": mock.MagicMock(),
        }
        sys.modules.pop("infrastructure.commandlog.syslog_receiver", None)
        with mock.patch.dict(sys.modules, fake_mods):
            try:
                from infrastructure.commandlog import syslog_receiver

                r = syslog_receiver.Receiver(udp=False)
                r.exact = {"10.0.0.5": "cisco"}
                r.rate_second = int(time.monotonic())
                r.rate["10.0.0.5"] = syslog_receiver.RATE_PER_SECOND + 5
                r.handle(b"<185>Dec 18 10:00:00 rtr %IOSXE_PEM-3-PEMFAIL: The PEM in slot P0 failed", "10.0.0.5", tcp=True)
                self.assertEqual(len(r.alarms), 1)
                self.assertEqual(r.alarms[0]["kind"], "power")

                r.tcp_devices["10.0.0.9"] = time.monotonic() - (syslog_receiver.TCP_DEVICE_TTL + 10)
                r.close_idle(time.monotonic())
                self.assertNotIn("10.0.0.9", r.tcp_devices)
                r.events, r.alarms = [{}] * 4, [{}] * 5
                before = r.dropped
                with mock.patch.object(syslog_receiver, "MAX_PENDING", 2), \
                        mock.patch.object(syslog_receiver.services, "record", side_effect=syslog_receiver.DatabaseError):
                    self.assertFalse(r.flush())
                    self.assertEqual(r.dropped, before + 5)
                    self.assertEqual((len(r.events), len(r.alarms)), (2, 2))
            finally:
                sys.modules.pop("infrastructure.commandlog.syslog_receiver", None)

        with alerts._DEDUP_LOCK:
            alerts._DEDUP_SENT.clear()
        with mock.patch.dict(os.environ, {"DBMS_ALERT_EMAILS": "noc@example.org"}), \
                mock.patch("threading.Thread") as thread_cls:
            alerts.send_alert("T1", "B1", dedup_key="k:1", cooldown_s=300)
            alerts.send_alert("T1", "B1", dedup_key="k:1", cooldown_s=300)
            self.assertEqual(thread_cls.call_count, 1)
