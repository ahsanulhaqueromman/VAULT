"""Test only the two offline handoff helpers. Never execute the backup job, GPG, or a dump."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "deploy/maintenance/backup_vault.sh"
GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")
BASH = str(GIT_BASH) if os.name == "nt" and GIT_BASH.is_file() else shutil.which("bash")


@unittest.skipUnless(BASH, "Bash required for isolated handoff helpers")
class TransferTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        source = SCRIPT.read_text(encoding="utf-8")
        self.helpers = source[source.index("validate_transfer() {"):source.index('[ "$(id -u)"')]
        self.assertNotIn("pg_dump", self.helpers)
        self.assertNotIn("ENV_FILE", self.helpers)
        self.assertNotIn("gpg --", self.helpers)

    def evaluate(self, body):
        env = {k: v for k, v in os.environ.items() if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP")}
        script = ('set -eu\ndie() { echo "$1"; exit 1; }\n'
                  'sha256sum() { shift; printf "stub %s\\n" "$@"; }\n'
                  'rm() { :; }\n' + self.helpers + "\n" + body + "\n")
        return subprocess.run([BASH, "--noprofile", "--norc", "-s"], cwd=self.folder, env=env,
                              input=script, text=True, capture_output=True, timeout=15)

    def test_for_transfer_preflight_rejects_plaintext_short_id_and_missing_inputs(self):
        for args, reason in (("ALLOW_PLAINTEXT=1", "plaintext"),
                             ("ALLOW_PLAINTEXT=0 GPG_TO=short", "fingerprint"),
                             ("ALLOW_PLAINTEXT=0 GPG_TO=$(printf '%040d' 0) DATA_DIR=.", "directory")):
            with self.subTest(reason=reason):
                result = self.evaluate(args + " validate_transfer")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stdout)

    def prepare_set(self):
        self.names = ["app.gpg", "radius.gpg", "keys.gpg", "configs.gpg"]
        for name in self.names + ["unrelated.gpg", "plain"]:
            (self.folder / name).write_text("fixture")
        return ("DEST=. STAMP=fixture DBMS_SQL=./app.gpg RAD_SQL=./radius.gpg "
                "KEYS_TAR=./keys.gpg CONF_TAR=./configs.gpg publish_manifest")

    def test_missing_or_unencrypted_member_never_publishes(self):
        body = self.prepare_set()
        for file in ("absent.gpg", "plain"):
            result = self.evaluate(body.replace("app.gpg", file))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(list(self.folder.glob("vault-set-*")))

    def test_checksum_failure_leaves_no_marker(self):
        result = self.evaluate("sha256sum() { return 1; }\n" + self.prepare_set())
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(self.folder.glob("vault-set-*")))

    def test_marker_references_only_four_relative_names_and_cannot_overwrite(self):
        body = self.prepare_set()
        result = self.evaluate(body)
        self.assertEqual(result.returncode, 0, result.stderr)
        marker = self.folder / "vault-set-fixture.sha256"
        self.assertEqual(marker.read_text().splitlines(), ["stub " + name for name in self.names])
        self.assertNotEqual(self.evaluate(body).returncode, 0)
