"""Test BlastRADIUS (CVE-2024-3596) enforcement in enable_blastradius.sh and radius.js."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "deploy" / "radius" / "enable_blastradius.sh"
RADIUS_JS = ROOT / "presentation" / "static" / "js" / "pages" / "radius.js"


@unittest.skipUnless(shutil.which("bash") and shutil.which("awk"), "requires bash and awk")
class BlastRadiusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = SCRIPT.read_text()
        # Extract the exact section-2 awk rewrite block from enable_blastradius.sh.
        start = text.index("# 2. verify and enforce")
        end = text.index("# 3. does FreeRADIUS accept it?")
        cls.rewrite_block = text[start:end]

    def run_rewrite(self, conf_text):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "radiusd.conf"
            conf.write_text(conf_text)
            program = (
                'set -uo pipefail\n'
                'CONF="$1"\n'
                'VERSION="3.2.5"\n'
                'ok() { echo "  ok   $*"; }\n'
                'fail() { echo "ERROR $*" >&2; exit 1; }\n'
                + self.rewrite_block
                + '\necho "UPDATED"\n'
            )
            result = subprocess.run(
                ["bash", "-c", program, "fixture", str(conf)],
                text=True, capture_output=True, timeout=20, check=False,
            )
            return result, conf.read_text()

    def test_adds_auto_settings_when_missing(self):
        conf = "security {\n\tmax_attributes = 200\n}\n"
        result, updated = self.run_rewrite(conf)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UPDATED", result.stdout)
        self.assertIn("require_message_authenticator = auto", updated)
        self.assertIn("limit_proxy_state = auto", updated)

    def test_no_change_when_already_auto_or_yes_inside_security(self):
        conf = (
            "security {\n"
            "\trequire_message_authenticator = yes\n"
            "\tlimit_proxy_state = auto\n"
            "}\n"
        )
        result, updated = self.run_rewrite(conf)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already set", result.stdout)
        self.assertEqual(updated, conf)

    def test_replaces_no_and_false_inside_security(self):
        conf = (
            "security {\n"
            "\trequire_message_authenticator = no\n"
            "\tlimit_proxy_state = false\n"
            "}\n"
        )
        result, updated = self.run_rewrite(conf)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UPDATED", result.stdout)
        self.assertIn("\trequire_message_authenticator = auto\n", updated)
        self.assertIn("\tlimit_proxy_state = auto\n", updated)
        self.assertNotIn("= no", updated)
        self.assertNotIn("= false", updated)

    def test_ignores_directives_outside_security_section(self):
        conf = (
            "client example {\n"
            "\trequire_message_authenticator = yes\n"
            "\tlimit_proxy_state = yes\n"
            "}\n"
            "security {\n"
            "\tmax_attributes = 200\n"
            "}\n"
        )
        result, updated = self.run_rewrite(conf)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UPDATED", result.stdout)
        sec = updated.split("security {", 1)[1]
        self.assertIn("require_message_authenticator = auto", sec)
        self.assertIn("limit_proxy_state = auto", sec)

    def test_disables_later_override_to_no_without_downgrading_yes(self):
        conf = (
            "security {\n"
            "\trequire_message_authenticator = yes\n"
            "\trequire_message_authenticator = no\n"
            "\tlimit_proxy_state = auto\n"
            "}\n"
        )
        result, updated = self.run_rewrite(conf)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UPDATED", result.stdout)
        self.assertIn("\trequire_message_authenticator = yes\n", updated)
        self.assertIn("# disabled by enable_blastradius.sh:", updated)

    def test_fails_when_security_section_is_missing(self):
        result, _ = self.run_rewrite("max_requests = 16384\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no security { } section", result.stderr)

    def test_mikrotik_guide_does_not_disable_message_auth(self):
        js = RADIUS_JS.read_text()
        self.assertNotIn("require-message-auth=no", js)
        self.assertIn("enable_blastradius.sh", js)
