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
