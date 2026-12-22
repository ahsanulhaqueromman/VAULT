"""Exercise the maintenance script without a server, credentials or device traffic."""
import codecs
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from deploy.maintenance import restrict_device_networks as policy


class InventoryPolicyTests(unittest.TestCase):
    def setUp(self):
        self.state = dict(hosts=["10.0.0.9", "10.0.0.10", "2001:db8::a"], networks=[], busy=False, blocked=0)
        self.entries = ["10.0.0.9/32", "10.0.0.10/32", "2001:db8::a/128"]
        self.expected = dict(self.state, networks=self.entries)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.env = Path(folder.name) / ".env"
        self.original = codecs.BOM_UTF8 + b"# DBMS_ALLOWED_NETWORKS=\r\nOTHER='keep me'\r\n"
        self.env.write_bytes(self.original)
        self.backups = self.env.parent / "private"

    def run_policy(self, states, apply=True, inventory=False):
        responses = [json.dumps(s) if isinstance(s, dict) else s for s in states]
        manage = Mock(side_effect=responses)
        metadata = Mock(st_mode=stat.S_IFREG | 0o640, st_uid=0, st_gid=42)
        with patch.object(policy, "BACKUPS", self.backups), patch.object(Path, "lstat", return_value=metadata), \
                patch.object(os, "fchown", create=True) as owner, patch.object(os, "fchmod", create=True) as mode, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            policy.restrict(self.env, manage, apply, inventory)
        self.assertNotIn("10.0.0.", output.getvalue())
        self.assertNotIn("OTHER", output.getvalue())
        if owner.called:
            self.assertEqual(owner.call_args.args[1:], (0, 42))
            self.assertEqual(mode.call_args.args[1:], (0o640,))
        return manage

    def test_verified_update_preserves_settings_and_backup(self):
        manage = self.run_policy([self.state, self.expected, self.expected, ""])
        self.assertEqual(self.env.read_bytes(), self.original + b"DBMS_ALLOWED_NETWORKS=" +
                         ",".join(self.entries).encode() + b"\r\n")
        self.assertEqual([p.read_bytes() for p in self.backups.iterdir()], [self.original])
        self.assertEqual(json.loads(manage.call_args_list[1].kwargs["input"]), self.entries)
        manage.assert_called_with("check", "--deploy")
        self.run_policy([self.expected])
        self.assertEqual(len(list(self.backups.iterdir())), 1)

    def test_preview_writes_nothing(self):
        self.run_policy([self.state, self.expected], apply=False)
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertFalse(self.backups.exists())

    def test_live_policy_migrates_a_matching_snapshot_without_loosening_manual_limits(self):
        live = dict(self.state, networks=["inventory"])
        self.run_policy([live])
        self.assertEqual(self.env.read_bytes(), self.original)
        with self.assertRaises(ValueError):
            self.run_policy([dict(self.state, networks=["10.0.0.0/8"])], inventory=True)
        self.env.write_bytes(policy.updated_env(self.original, self.entries))
        self.run_policy([self.expected, live, live, ""], inventory=True)
        self.assertEqual(self.env.read_bytes(), self.original + b"DBMS_ALLOWED_NETWORKS=inventory\r\n")

    def test_reject_unsafe_or_incomplete_inventory_and_existing_restrictions(self):
        for change in (dict(hosts=[]), dict(hosts=["router.example"]), dict(hosts=["10.0.0.4/24"]),
                       dict(hosts=["2001:db8::1%eth0"]), dict(blocked=1), dict(busy=True),
                       dict(networks=["10.0.0.0/8"]), dict(networks=["invalid"]),
                       dict(networks=["0.0.0.0/0", "2001:db8::/32"])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.run_policy([dict(self.state, **change)])
        with self.assertRaises(ValueError):
            self.run_policy([self.state, dict(self.expected, blocked=1)])
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertFalse(self.backups.exists())

    def test_verification_failure_restores_original(self):
        for result in ([dict(self.expected, hosts=["10.0.0.9"])], [dict(self.expected, busy=True)],
                       [self.state], [self.expected, "WARNINGS: vault.W005"],
                       [self.expected, subprocess.CalledProcessError(1, "check")]):
            with self.subTest(result=result), self.assertRaises((ValueError, subprocess.CalledProcessError)):
                self.run_policy([self.state, self.expected, *result])
            self.assertEqual(self.env.read_bytes(), self.original)

    def test_mapped_addresses_are_pinned_and_deduplicated(self):
        state = dict(self.state, hosts=["::ffff:10.0.0.9", "10.0.0.9"])
        self.assertEqual(policy.plan(state), ["10.0.0.9/32"])

    def test_replace_only_one_active_assignment(self):
        raw = self.original + b" export DBMS_ALLOWED_NETWORKS = '0.0.0.0/0'\r\n"
        self.assertEqual(policy.updated_env(raw, ["10.0.0.1/32"]),
                         self.original + b"DBMS_ALLOWED_NETWORKS=10.0.0.1/32\r\n")
        with self.assertRaises(ValueError):
            policy.updated_env(raw + b"DBMS_ALLOWED_NETWORKS=\n", self.entries)

    def test_large_environment_would_break_ping(self):
        with self.assertRaisesRegex(ValueError, "Too many"):
            policy.plan(dict(self.state, hosts=[f"2001:db8::{i:x}" for i in range(10000)]))
