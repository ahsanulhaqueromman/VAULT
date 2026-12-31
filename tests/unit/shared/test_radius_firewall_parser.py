"""Test the production client parser without root, PostgreSQL, or touching UFW."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
RADIUS = ROOT / "deploy" / "radius"


@unittest.skipUnless(shutil.which("bash") and shutil.which("python3"), "requires Linux deployment tools")
class RadiusFirewallParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = (RADIUS / "vault-radius-firewall").read_text()
        # Execute the exact parser, ending before the first UFW command.
        cls.parser = script[script.index('conf=""\n'):script.index("WANT=()")]
        generator = (RADIUS / "enable_dynamic_clients.sh").read_text()
        cls.dynamic = generator.split("<<'CONF'\n", 1)[1].split("\nCONF\n", 1)[0]
        cls.local = (
            "client localhost {\n    ipaddr = 127.0.0.1\n}\n"
            "client localhost_ipv6 {\n    ipv6addr = ::1\n}\n"
        )

    def parse(self, conf="", rows=""):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "clients.conf"
            fixture.write_text(conf)
            program = (
                'set -euo pipefail\nCLIENTS_CONF="$1"\nrows="$2"\n'
                + self.parser
                + 'printf "%s\\n" "$parsed"\n'
            )
            return subprocess.run(
                ["bash", "-c", program, "fixture", str(fixture), rows],
                text=True, capture_output=True, timeout=20, check=False,
            )

    def test_fresh_install_dynamic_lookup_is_not_a_firewall_grant(self):
        result = self.parse(self.local + self.dynamic)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "")

    def test_only_real_clients_are_retained(self):
        result = self.parse(
            self.local + self.dynamic +
            '\nclient site {\n    ipaddr = 192.0.2.4\n}\n',
            "192.0.2.4\n198.51.100.0/24\n2001:db8::2\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(result.stdout.splitlines()),
                         {"192.0.2.4", "198.51.100.0/24", "2001:db8::2"})

    def test_static_or_database_wildcard_still_fails_closed(self):
        for wildcard, family_key in (("0.0.0.0/0", "ipv4addr"), ("::/0", "ipv6addr")):
            for key in ("ipaddr", family_key):
                for value in (wildcard, f'"{wildcard}"', f"'{wildcard}'"):
                    with self.subTest(key=key, value=value):
                        conf = self.local + self.dynamic + (
                            f"\nclient bad {{\n    {key} = {value}\n}}\n"
                        )
                        result = self.parse(conf)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("Unrestricted RADIUS client network", result.stderr)
                        self.assertEqual(result.stdout, "")
            result = self.parse(self.local + self.dynamic, wildcard)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unrestricted RADIUS client network", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_overbroad_prefix_and_special_ranges_fail_closed(self):
        for bad_net in ("0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/7", "::/1", "2001:db8::/31"):
            with self.subTest(bad_net=bad_net):
                result = self.parse(self.local + self.dynamic, bad_net)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Unrestricted RADIUS client network", result.stderr)
        for bad_addr in ("224.0.0.1/32", "169.254.1.1/32", "fe80::1/128"):
            with self.subTest(bad_addr=bad_addr):
                result = self.parse(self.local + self.dynamic, bad_addr)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid RADIUS client address", result.stderr)

    def test_modified_or_duplicate_managed_block_fails_closed(self):
        for malformed in (
            self.dynamic.replace("dbms_dynamic_clients", "unknown_lookup"),
            self.dynamic.replace("0.0.0.0/0", "0.0.0.0/1"),
            self.dynamic.replace("ipaddr =", "ipv4addr ="),
            self.dynamic.replace("dynamic_clients =", "unknown_key ="),
            self.dynamic.replace("lifetime = 60", "lifetime = 120"),
            self.dynamic.replace("lifetime = 60", "lifetime = 60\n    secret = extra"),
            self.dynamic + "\n" + self.dynamic,
            self.dynamic + "\nclient dbms_dynamic {\n}\n",
        ):
            with self.subTest(malformed=malformed):
                result = self.parse(self.local + malformed + "\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid or duplicate VAULT dynamic client block", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_unknown_client_address_fails_closed(self):
        result = self.parse(self.local + self.dynamic, "invalid.example")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid RADIUS client address", result.stderr)
