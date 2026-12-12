"""Syslog over TCP (RFC 6587): both framings, partial reads and garbage."""
import unittest

from domain.commandlog.syslog_framing import MAX_FRAME, MAX_MESSAGE, FramingError, split_frames


class FramingTests(unittest.TestCase):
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
