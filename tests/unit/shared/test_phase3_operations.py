"""Phase 3 shell regressions: run only extracted code with fake commands and fixture files."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
RADIUS = ROOT / "deploy" / "radius"

@unittest.skipUnless(shutil.which("bash") and shutil.which("python3"), "Linux deployment fixtures")
class OperationsTests(unittest.TestCase):
    def test_rate_limit_path_spaces_glob_and_rollback(self):
        installer = (ROOT / "deploy/install.sh").read_text()
        start = installer.index('    # API rate limit of older installs')
        block = installer[installer.index("    mapfile", start):installer.index('    if grep -qE "listen[[:space:]]+[^;]*443"', start)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "conf with spaces"
            nested.mkdir()
            targets = [nested / "site [one].conf", nested / "site two.conf"]
            originals = ["limit_req_zone $x zone=vault_api:10m rate=120r/m;\n",
                         "limit_req zone=vault_api burst=40 nodelay;\n"]
            for target, content in zip(targets, originals):
                target.write_text(content)
            backup = root / "backup"
            backup.mkdir()
            # Only the scan is mocked; real cp/sed/readlink execute on temp files.
            fixture = """
set -euo pipefail
BACKUP_ROOT=$1; STAMP=fixture; MODE=$2; shift 2
FILES=("$@")
grep() { if [ "$1" = -RlE ] || [ "$1" = -RlzE ]; then
  if [ "$1" = -RlzE ]; then printf '%s\\0' "${FILES[@]}"; else printf '%s\\n' "${FILES[@]}"; fi
else command grep "$@"; fi; }
nginx() {
  if [ "$MODE" = fail ] && command grep -q 'rate=600r/m' "${FILES[0]}"; then return 1; fi
  return 0
}
reload_calls=0
systemctl() {
  reload_calls=$((reload_calls + 1)); echo "reload"
  if [ "$MODE" = reload_fail ] && [ "$reload_calls" = 1 ]; then return 1; fi
  if [ "$MODE" = rollback_reload_fail ]; then return 1; fi
  return 0
}
die() { echo "DIE:$*" >&2; exit 1; }
ok() { echo "OK:$*"; }
warn() { echo "WARN:$*"; }
""" + block
            for mode in ("ok", "fail", "reload_fail", "rollback_reload_fail"):
                with self.subTest(mode=mode):
                    for f, content in zip(targets, originals):
                        f.write_text(content)
                    result = subprocess.run(["bash", "-c", fixture, "fixture", str(backup), mode,
                                             *map(str, targets)], text=True, capture_output=True,
                                            timeout=20)
                    self.assertEqual(result.returncode == 0, mode != "rollback_reload_fail",
                                     result.stdout + result.stderr)
                    self.assertEqual([f.read_text() for f in targets],
                                     [v.replace("120r/m", "600r/m").replace("burst=40 ", "burst=120 ")
                                      for v in originals] if mode == "ok" else originals)
                    if mode in ("reload_fail", "rollback_reload_fail"):
                        self.assertEqual(result.stdout.splitlines().count("reload"), 2)
                    if mode == "rollback_reload_fail":
                        self.assertIn("reloading the restored nginx configuration failed", result.stderr)

    def reconcile(self, rules, udp="0", port="514", active="1", tcp="1", udp_socket="0"):
        script = (RADIUS / "vault-radius-firewall").read_text()
        block = script[script.index("# ---- syslog (Session Log):"):]
        # Stub everything except the exact reconciliation block. The root systemd check
        # is replaced with a fixture unit path; no actual system services or UFW invoked.
        with tempfile.TemporaryDirectory() as directory:
            unit = Path(directory) / "vault-syslog.service"
            unit.touch()
            block = block.replace("/etc/systemd/system/vault-syslog.service", str(unit))
            lib = ROOT / "deploy/lib/syslog.sh"
            program = """
set -euo pipefail
SYSLOG_PORT=$1; SYSLOG_UDP=$2; ACTIVE=$3; TCP=$4; UDP=$5; added_rules=$6
SYSLOG_TAG=vault-syslog
WANT=(192.0.2.4)
systemctl() {
    if [ "$1" = is-active ]; then [ "$ACTIVE" = 1 ]; else echo 123; fi
}
ss() {
    if [[ "$*" = *-tlnp* ]]; then
      [ "$TCP" = 1 ] && echo 'tcp LISTEN 0 128 0.0.0.0:514 0.0.0.0:* users:(("python",pid=123,fd=4))'
    else
      [ "$UDP" = 1 ] && echo 'udp UNCONN 0 0 0.0.0.0:514 0.0.0.0:* users:(("python",pid=123,fd=4))'
    fi
    return 0
}
ufw() { printf 'UFW:%s\\n' "$*" >&2; }
in_list() { local x="$1"; shift; local y; for y in "$@"; do [ "$x" = "$y" ] && return 0; done; return 1; }
""" + (lib.read_text() if lib.exists() else "") + "\n" + block
            return subprocess.run(["bash", "-c", program, "fixture", port, udp, active, tcp, udp_socket, rules],
                                  text=True, capture_output=True, timeout=20)

    def test_tcp_only_retires_managed_udp_and_preserves_unrelated(self):
        result = self.reconcile(
            "ufw allow from 192.0.2.4 to any port 514 proto udp comment 'vault-syslog'\n"
            "ufw allow from 198.51.100.8 to any port 514 proto udp comment 'other-rule'\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("delete allow proto udp from 192.0.2.4 to any port 514", result.stderr)
        self.assertIn("allow proto tcp from 192.0.2.4 to any port 514", result.stderr)
        self.assertNotIn("allow proto udp from 198.51.100.8", result.stderr)
        self.assertNotIn("UFW:allow proto udp", result.stderr)

    def test_tcp_only_does_not_retire_udp_until_receiver_matches(self):
        result = self.reconcile("ufw allow from 192.0.2.4 to any port 514 proto udp comment 'vault-syslog'",
                                udp="0", udp_socket="1")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("UFW:", result.stderr)

    def test_failed_receiver_leaves_syslog_rules_unchanged(self):
        result = self.reconcile("", active="0", tcp="0")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("UFW:", result.stderr)

    def test_mixed_mode_reenables_udp_and_is_idempotent(self):
        tcp_rule = "ufw allow proto tcp from 192.0.2.4 to any port 514 comment 'vault-syslog'"
        udp_rule = "ufw allow from 192.0.2.4 to any port 514 proto udp comment 'vault-syslog'"
        result = self.reconcile(tcp_rule, udp="1", udp_socket="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UFW:allow proto udp from 192.0.2.4", result.stderr)
        self.assertNotIn("UFW:--force delete", result.stderr)
        result = self.reconcile(tcp_rule + "\n" + udp_rule, udp="1", udp_socket="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("UFW:", result.stderr)
        self.assertIn("UDP and TCP", result.stdout)

    def test_changed_port_adds_new_before_removing_old(self):
        result = self.reconcile(
            "ufw allow proto tcp from 192.0.2.4 to any port 514 comment 'vault-syslog'\n"
            "ufw allow proto udp from 192.0.2.4 to any port 514 comment 'vault-syslog'\n"
            "ufw allow proto tcp from 192.0.2.4 to any port 12345 comment 'manual'",
            port="5514", udp="1", udp_socket="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        actions = result.stderr.splitlines()
        add_indices = [i for i, line in enumerate(actions) if "UFW:allow" in line]
        delete_indices = [i for i, line in enumerate(actions) if "delete allow" in line]
        self.assertEqual((len(add_indices), len(delete_indices)), (2, 2))
        self.assertLess(max(add_indices), min(delete_indices))
        self.assertNotIn("12345", result.stderr)

    def test_manual_matching_rule_is_not_relabelled(self):
        result = self.reconcile("ufw allow proto tcp from 192.0.2.4 to any port 514 comment 'manual'")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("UFW:", result.stderr)

    def test_ambiguous_or_modified_tagged_rule_is_not_changed(self):
        for rules in (
            "ufw allow proto udp from 192.0.2.4 to any port 514 comment 'vault-syslog'\n"
            "ufw allow proto udp from 192.0.2.4 to any port 514 comment 'manual'",
            "ufw deny proto udp from 192.0.2.4 to any port 514 comment 'vault-syslog'",
        ):
            result = self.reconcile(rules)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("UFW:", result.stderr)

    def test_policy_parser_matches_receiver_flag_values_and_rejects_invalid(self):
        lib = ROOT / "deploy/lib/syslog.sh"
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / ".env"
            for content, expected in (
                ("", "514 1"),
                ("\ufeffexport SYSLOG_PORT = '5514' # comment\nDBMS_SYSLOG_UDP=off\nDBMS_SYSLOG_UDP=on", "5514 0"),
                ("SYSLOG_PORT=00514\nDBMS_SYSLOG_UDP=yes", "514 1"),
                ("SYSLOG_PORT=0", None),
                ("SYSLOG_PORT=65536", None),
                ("DBMS_SYSLOG_UDP=maybe", None),
                ("DBMS_SYSLOG_UDP=$(touch sentinel)", None),
            ):
                with self.subTest(content=content):
                    fixture.write_text(content)
                    result = subprocess.run(
                        ["bash", "-c", 'source "$1"; syslog_config "$2"', "fixture", str(lib), str(fixture)],
                        text=True, capture_output=True, timeout=20)
                    self.assertEqual(result.returncode == 0, expected is not None)
                    if expected:
                        self.assertEqual(result.stdout.strip(), expected)

    def test_unmanaged_deny_is_not_replaced_by_an_allow(self):
        # UFW replaces an exact tuple when only action/log/comment differ.
        result = self.reconcile("ufw deny from 192.0.2.4 to any port 514 proto tcp comment 'manual-block'")
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("UFW:", result.stderr)

    def test_unmanaged_logged_allow_is_not_replaced(self):
        result = self.reconcile("ufw allow log from 192.0.2.4 to any port 514 proto tcp comment 'manual'")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("UFW:", result.stderr)
