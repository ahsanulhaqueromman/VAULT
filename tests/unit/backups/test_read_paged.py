"""read_paged: a paged device's output is saved exactly as the configuration, without pager leftovers.

Netmiko's read_channel turns every lone CR into LF, so a device's "erase the --More-- line" (CR, spaces, CR)
reaches VAULT as an empty line and a line of spaces. Those must not end up in the saved configuration, and the
indentation of the line after a page break must be kept."""
import unittest

from infrastructure.backups.ssh_client import DeviceSilent, FortinetReadOnlySSH, _READ_ONLY_DRIVERS, read_paged

PROMPT = "FGT-TEST # "


class FakeConn:
    """Sends the echoed command, then one page per space pressed, then the prompt."""
    RETURN = "\n"
    base_prompt = "FGT-TEST"

    def __init__(self, pages, page_break):
        self.chunks = ["show full-configuration\n" + pages[0]]
        self.rest, self.page_break, self.sent = list(pages[1:]), page_break, []

    def clear_buffer(self):
        pass

    def write_channel(self, data):
        self.sent.append(data)
        if data == " " and self.rest:
            self.chunks.append(self.page_break[1] + self.rest.pop(0) + ("" if self.rest else PROMPT))

    def read_channel(self):
        if not self.chunks:
            return ""
        chunk = self.chunks.pop(0)
        if self.rest or not chunk.endswith(PROMPT):
            chunk += self.page_break[0] if self.rest else PROMPT
        return chunk


PAGES = ["config system global\n    set hostname FGT\n", "    set timezone 04\nend\n", "config system dns\n    set primary 1.1.1.1\nend\n"]
EXPECTED = "config system global\n    set hostname FGT\n    set timezone 04\nend\nconfig system dns\n    set primary 1.1.1.1\nend"

# (marker the device shows, what it sends after space) as VAULT receives them (CR already turned into LF)
STYLES = {
    "FortiOS: CR, spaces, CR": ("--More-- ", "\n         \n"),
    "backspaces": ("--More--", "\x08" * 8 + " " * 8 + "\x08" * 8),
    "plain newline, no erase": ("--More--", "\n"),
    "Cisco-style ' --More-- '": (" --More-- ", "\n          \n"),
    "ANSI-wrapped --More--": ("\x1b[7m--More--\x1b[0m", "\n"),
    "TP-Link Omada": ("Press any key to continue (Q to quit)", "\n"),
    "TP-Link JetStream": ("More: <space>,  Quit: q or CTRL+Z, One line: <return>", "\n"),
    "Huawei VT100 erase": ("---- More ----", "\x1b[14D              \x1b[14D"),
}


class ReadPagedTests(unittest.TestCase):
    def stream(self, *chunks, base="LAB", prompt="LAB#"):
        conn = FakeConn([""], ("", ""))
        conn.base_prompt = base
        conn.find_prompt = lambda: prompt
        pending = iter(chunks)
        conn.read_channel = lambda: next(pending, "")
        return conn

    def test_echo_and_no_echo_keep_first_line(self):
        for echo in ("", "show\r\n", "LAB#show\n"):
            conn = self.stream(echo + "hostname LAB\ninterface Gi1\nLAB#")
            self.assertEqual(read_paged(conn, "show", idle=.2), "hostname LAB\ninterface Gi1")

    def test_full_prompt_and_split_lookalikes(self):
        for prompt in ("LAB#", "LAB (global) #", "<LAB>", "LAB(config)#"):
            conn = self.stream("show\nfirst\nLAB2#", "\nsecond\nLAB#", "more\nlast\n",
                               prompt[:-1], prompt[-1:], prompt=prompt)
            self.assertEqual(read_paged(conn, "show", idle=.2), "first\nLAB2#\nsecond\nLAB#more\nlast")

    def test_indented_prompt_lookalike_survives_a_quiet_read(self):
        conn = self.stream("show\nbody\n  LAB#", "", "\nmore\nLAB#")
        self.assertEqual(read_paged(conn, "show", idle=.5), "body\n  LAB#\nmore")

    def test_incomplete_or_empty_output_is_refused(self):
        for chunk in ("show\nLAB#", "show\nfirst\nLAB2#", "show\n--More--"):
            with self.assertRaises((ValueError, DeviceSilent)):
                read_paged(self.stream(chunk), "show", idle=.1)

    def test_pager_without_continuation_cannot_publish_partial_data(self):
        with self.assertRaisesRegex(ValueError, "after pager"):
            read_paged(self.stream("show\nfirst\n--More--", "\nLAB#"), "show", idle=.2)

    def test_output_limits_are_bytes_and_release_on_failure(self):
        from unittest.mock import patch
        from infrastructure.backups import ssh_client as ssh
        with patch.object(ssh, "COMMAND_BYTES", 8), patch.object(ssh, "ACTIVE_BYTES", 12):
            self.assertEqual(read_paged(self.stream("éa\nLAB#"), "show", idle=.2), "éa")
            with self.assertRaisesRegex(ValueError, "output limit"):
                read_paged(self.stream("ééé\nLAB#"), "show", idle=.2)
            with ssh.output_budget() as reserve:
                reserve("12345678")
                with self.assertRaisesRegex(ValueError, "output limit"):
                    read_paged(self.stream("x\nLAB#"), "show", idle=.2)
            self.assertEqual(ssh._active_bytes, 0)

    def test_concurrent_sessions_share_capacity_and_release_it(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from unittest.mock import patch
        from infrastructure.backups import ssh_client as ssh

        ready, finish = Event(), Event()

        def hold():
            with ssh.output_budget() as reserve:
                reserve("12345678")
                ready.set()
                self.assertTrue(finish.wait(5))

        with patch.object(ssh, "ACTIVE_BYTES", 12), ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(hold)
            try:
                self.assertTrue(ready.wait(5))
                with self.assertRaisesRegex(ssh.OutputLimitExceeded, "Concurrent SSH"):
                    read_paged(self.stream("x\nLAB#"), "show", idle=.5)
            finally:
                finish.set()
            future.result()
            self.assertEqual(read_paged(self.stream("x\nLAB#"), "show", idle=.5), "x")
            self.assertEqual(ssh._active_bytes, 0)

    def test_literal_pager_text_and_indented_first_line_are_preserved(self):
        conn = self.stream("    show\nbanner --More-- literal\n--More--", "\n    next\nLAB#")
        self.assertEqual(read_paged(conn, "show", idle=.2), "    show\nbanner --More-- literal\n    next")
        self.assertEqual(conn.sent.count(" "), 1)

    def test_nonpaged_driver_drain_is_bounded_before_assembly(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from infrastructure.backups import ssh_client as ssh

        conn = self.stream()
        def read():
            return "1234"

        conn.channel = SimpleNamespace(read_buffer=read)
        conn.send_command = lambda *args, **kwargs: conn.channel.read_buffer() + conn.channel.read_buffer()
        session = SimpleNamespace(conn=conn, vendor=SimpleNamespace(paged=False))
        with patch.object(ssh, "COMMAND_BYTES", 7):
            with self.assertRaisesRegex(ValueError, "output limit"):
                ssh.run_command(session, "show version", command_timeout=2, idle=1)
        self.assertIs(conn.channel.read_buffer, read)
        self.assertEqual(ssh._active_bytes, 0)

    def test_saved_text_is_exactly_the_configuration(self):
        for style, page_break in STYLES.items():
            with self.subTest(style=style):
                conn = FakeConn(PAGES, page_break)
                self.assertEqual(read_paged(conn, "show full-configuration", timeout=10, idle=5), EXPECTED)
                self.assertEqual(conn.sent.count(" "), 2)          # one space per page break, nothing else typed

    def test_large_configuration_is_read_quickly(self):
        """3,000 pages (~70,000 lines): only the latest screen is checked, and no pause while data keeps coming."""
        import time
        pages = ["config firewall address\n" + "".join(f"    edit \"h{p}-{i}\"\n" for i in range(22)) + "end\n"
                 for p in range(3000)]
        conn = FakeConn(pages, STYLES["FortiOS: CR, spaces, CR"])
        started = time.monotonic()
        text = read_paged(conn, "show full-configuration", timeout=60, idle=5)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(text, "".join(pages).strip("\n"))
        self.assertEqual(conn.sent.count(" "), 2999)

    def test_marker_split_across_two_reads(self):
        conn = FakeConn(PAGES, STYLES["plain newline, no erase"])
        real, pending = conn.read_channel, []

        def split_read():
            if pending:
                return pending.pop()
            chunk = real()
            if chunk.endswith("--More--"):
                pending.append("More--")
                return chunk[:-6]
            return chunk
        conn.read_channel = split_read
        self.assertEqual(read_paged(conn, "show full-configuration", timeout=10, idle=5), EXPECTED)

    def test_empty_prompt_does_not_truncate_on_trailing_hash(self):
        class NoPromptConn(FakeConn):
            base_prompt = ""

            def read_channel(self):
                return self.chunks.pop(0) if self.chunks else ""

        conn = NoPromptConn(["! banner #\n"], ("", ""))
        with self.assertRaises(DeviceSilent):
            read_paged(conn, "show full-configuration", timeout=5, idle=0.05)


class FortinetDriverTests(unittest.TestCase):
    def test_fortinet_sessions_never_configure_the_console(self):
        self.assertIs(_READ_ONLY_DRIVERS["fortinet"], FortinetReadOnlySSH)
        conn = FortinetReadOnlySSH.__new__(FortinetReadOnlySSH)       # no network: only the paging behaviour
        self.assertEqual(conn.disable_paging(), "")

    def test_fortinet_is_read_page_by_page(self):
        from domain.devices.vendors import get_vendor
        self.assertTrue(get_vendor("fortinet").paged)

    def test_cisco_zero_bytes_running_config_raises(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest import mock
        from infrastructure.backups import ssh_client

        @contextmanager
        def fake_session(*_a, **_kw):
            yield SimpleNamespace(conn=SimpleNamespace(base_prompt="R1"), vendor=ssh_client.get_vendor("cisco_ios"))

        dev = SimpleNamespace(ip="10.0.0.1", device_type="cisco_ios", command="")
        with mock.patch.object(ssh_client, "open_session", fake_session), \
                mock.patch.object(ssh_client, "run_command", return_value="Building configuration...\nCurrent configuration : 0 bytes\nend"):
            with self.assertRaises(ValueError):
                ssh_client.fetch_config(dev)

    def test_cisco_small_empty_stub_running_config_raises(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest import mock
        from infrastructure.backups import ssh_client

        @contextmanager
        def fake_session(*_a, **_kw):
            yield SimpleNamespace(conn=SimpleNamespace(base_prompt="R1"), vendor=ssh_client.get_vendor("cisco_ios"))

        dev = SimpleNamespace(ip="10.0.0.1", device_type="cisco_ios", command="")
        with mock.patch.object(ssh_client, "open_session", fake_session), \
                mock.patch.object(ssh_client, "run_command", return_value="Building configuration...\nCurrent configuration : 32 bytes\n!\nend"):
            with self.assertRaises(ValueError):
                ssh_client.fetch_config(dev)


if __name__ == "__main__":
    unittest.main()
