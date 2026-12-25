"""Run installer firewall decision blocks with fake commands, never root or UFW."""
import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]


@unittest.skipUnless(shutil.which("bash"), "requires Linux deployment tools")
class InstallerFirewallSequenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = (ROOT / "deploy/install.sh").read_text()
        cls.active_check = script[script.index("ufw_state() {"):script.index(
            "sync_managed_radius_firewall() {")]
        cls.initial = script[script.index("UFW_EXPECT_ACTIVE=0"):script.index('printf "${c_b}VAULT -')]
        radius_ready = script.index("      RADIUS_FIREWALL_READY=1")
        cls.radius_sync = script[
            script.index('      if [ "$(ufw_state)" = active ]; then', radius_ready):
            script.index("    else\n      FIREWALL_FAILED=1", radius_ready)]
        cls.activation = script[script.index("# ---- 8b. optional:"):script.index(
            "# ---- 8c. hardening:")]
        cls.final = script[script.index("# The syslog service is installed by now"):script.index(
            "# Check the final .env")]
        cls.finish = script[script.index('if [ "$FIREWALL_FAILED" = 1 ]; then'):script.index(
            'printf "\\n${c_g}Done.')]
        cls.helper = (ROOT / "deploy/radius/enable_firewall_sync.sh").read_text()

    def run_installer(self, mode="install", choice="y", available=True, active=False,
                      sync_fails=False, ready=True, enable_fails=False,
                      status_mode="normal", final_status_mode="", final_active=None,
                      final_available=None, section6_active_then_inactive=False):
        # Stub the shell functions even for status checks. Assert each sync happens only
        # when our fake UFW is available and active, never call a system command.
        mocks = """
exec 3>&2
command() {
  if [ "$*" = "-v ufw" ]; then [ "$AVAILABLE" = 1 ]; return; fi
  if [ "$*" = "-v nginx" ]; then return 0; fi
  return 1
}
ufw() {
  if [ "$*" = status ]; then
    if [ "$STATUS_MODE" = failure ]; then return 1; fi
    if [ "$STATUS_MODE" = unexpected ]; then echo "Unexpected status"; return 0; fi
    if [ "$ACTIVE" = 1 ]; then echo "Status: active"; else echo "Status: inactive"; fi
  elif [ "$*" = "--force enable" ]; then
    echo ENABLE >&3
    [ "$ENABLE_FAILS" = 0 ] || return 1
    ACTIVE=1
  elif [ "$1" = allow ]; then
    echo "ALLOW:$*" >&3
  else
    return 97
  fi
}
apt_install() { echo "INSTALL:$*"; AVAILABLE=1; }
ask() { echo "ASK" >> /dev/stderr; echo y; }
ok() { echo "OK:$*"; }
step() { echo "STEP:$*"; }
warn() { echo "WARN:$*"; }
die() { echo "ERROR:$*"; exit 1; }
sync_managed_radius_firewall() {
  [ "$AVAILABLE" = 1 ] && [ "$ACTIVE" = 1 ] || { echo "BAD_SYNC" >&2; return 98; }
  echo SYNC
  [ "$SYNC_FAILS" = 0 ]
}
"""
        section6 = ("ACTIVE=1\n" + self.radius_sync + "ACTIVE=0\n"
                    if section6_active_then_inactive else "")
        program = (
            "set -euo pipefail\nMODE=$1\nPRE_WANT_UFW=$2\n"
            "AVAILABLE=$3\nACTIVE=$4\nSYNC_FAILS=$5\nRADIUS_FIREWALL_READY=$6\nENABLE_FAILS=$7\n"
            "STATUS_MODE=$8\nFIREWALL_FAILED=0\n" + mocks + self.active_check + self.initial
            + section6 + self.activation
            + 'STATUS_MODE="${9:-$STATUS_MODE}"\nACTIVE="${10:-$ACTIVE}"\nAVAILABLE="${11:-$AVAILABLE}"\n'
            + self.final + self.finish + 'echo "FINISHED"\n'
        )
        args = [mode, choice, str(int(available)), str(int(active)), str(int(sync_fails)),
                str(int(ready)), str(int(enable_fails)), status_mode, final_status_mode,
                "" if final_active is None else str(int(final_active)),
                "" if final_available is None else str(int(final_available))]
        return subprocess.run(["bash", "-c", program, "fixture", *args],
                              capture_output=True, text=True, timeout=20, check=False)

    def test_fresh_selected_install_gets_missing_ufw_and_only_syncs_when_active(self):
        result = self.run_installer(available=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("INSTALL:ufw", result.stdout)
        self.assertIn("ALLOW:allow OpenSSH", result.stderr)
        self.assertLess(result.stderr.index("ALLOW:allow OpenSSH"), result.stderr.index("ENABLE"))
        self.assertEqual(result.stdout.splitlines().count("SYNC"), 2)
        self.assertNotIn("BAD_SYNC", result.stderr)
        self.assertIn("final managed firewall reconciliation succeeded", result.stdout)

    def test_existing_disabled_firewall_is_never_enabled_on_update(self):
        result = self.run_installer(mode="update", choice="")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("ENABLE", result.stderr)
        self.assertNotIn("ASK", result.stderr)
        self.assertNotIn("SYNC", result.stdout)
        self.assertIn("ufw is inactive", result.stdout)

    def test_declined_or_unavailable_firewall_is_reported_not_enabled(self):
        result = self.run_installer(choice="n", available=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("INSTALL:", result.stdout)
        self.assertNotIn("ENABLE", result.stderr)
        self.assertNotIn("SYNC", result.stdout)
        self.assertIn("ufw is not installed", result.stdout)

    def test_active_update_verifies_without_reenabling(self):
        result = self.run_installer(mode="update", choice="", active=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("ENABLE", result.stderr)
        self.assertEqual(result.stdout.splitlines().count("SYNC"), 1)

    def test_failed_final_sync_cannot_report_success(self):
        result = self.run_installer(mode="update", choice="", active=True, sync_fails=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Firewall setup or final reconciliation failed", result.stdout)
        self.assertNotIn("FINISHED", result.stdout)

    def test_failed_activation_cannot_report_success_or_run_sync(self):
        result = self.run_installer(enable_fails=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("SYNC", result.stdout)
        self.assertIn("Firewall setup or final reconciliation failed", result.stdout)
        self.assertNotIn("FINISHED", result.stdout)

    def test_unknown_status_never_activates_or_claims_success(self):
        for mode in ("install", "update"):
            for status_mode in ("failure", "unexpected"):
                with self.subTest(mode=mode, status_mode=status_mode):
                    result = self.run_installer(mode=mode, status_mode=status_mode)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("ENABLE", result.stderr)
                    self.assertNotIn("ASK", result.stderr)
                    self.assertNotIn("SYNC", result.stdout)
                    self.assertNotIn("FINISHED", result.stdout)
                    self.assertIn("could not determine ufw status", result.stdout)

    def test_unknown_final_status_on_previously_active_firewall_is_failure(self):
        for status_mode in ("failure", "unexpected"):
            with self.subTest(status_mode=status_mode):
                result = self.run_installer(mode="update", active=True, final_status_mode=status_mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("ENABLE", result.stderr)
                self.assertNotIn("SYNC", result.stdout)
                self.assertNotIn("FINISHED", result.stdout)
                self.assertIn("Managed firewall rules are not verified", result.stdout)

    def test_initially_active_firewall_cannot_disappear_and_report_success(self):
        for final_active, final_available in ((False, True), (True, False)):
            with self.subTest(final_active=final_active, final_available=final_available):
                for ready in (True, False):
                    result = self.run_installer(mode="update", active=True, ready=ready,
                                                final_active=final_active, final_available=final_available)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("ENABLE", result.stderr)
                    self.assertNotIn("SYNC", result.stdout)
                    self.assertNotIn("FINISHED", result.stdout)
                    self.assertIn("Firewall setup or final reconciliation failed", result.stdout)

    def test_firewall_observed_active_during_radius_setup_must_remain_active(self):
        result = self.run_installer(mode="update", active=False, section6_active_then_inactive=True)
        self.assertEqual(result.stdout.splitlines().count("SYNC"), 1)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("ENABLE", result.stderr)
        self.assertNotIn("FINISHED", result.stdout)
        self.assertIn("Firewall setup or final reconciliation failed", result.stdout)

    def test_manual_helper_still_syncs_and_installer_can_defer(self):
        tail = self.helper[self.helper.index('if [ "${SETUP_FIREWALL_NO_SYNC:-0}" = 1 ]; then'):]
        prefix = """
set -euo pipefail
SETUP_FIREWALL_NO_SYNC=$1
DEST=mock_sync
mock_sync() { echo SYNC; return 2; }
ok() { echo "OK:$*"; }
die() { echo "ERROR:$*"; exit 1; }
"""
        for flag in ("0", "1"):
            result = subprocess.run(["bash", "-c", prefix + tail, "fixture", flag],
                                    capture_output=True, text=True, timeout=20, check=False)
            if flag == "1":
                self.assertEqual(result.returncode, 0)
                self.assertNotIn("SYNC", result.stdout)
                self.assertIn("reconciliation deferred", result.stdout)
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("SYNC", result.stdout)
                self.assertIn("Firewall sync did not complete", result.stdout)
