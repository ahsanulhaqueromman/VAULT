"""Config Compliance Audit: multi-vendor policy checks and secret-safe snippet output."""
import unittest

from domain.backups import compliance, secret_masking


class ComplianceTests(unittest.TestCase):
    def test_cisco_compliant_config_passes_all_six_policies(self):
        cfg = "\n".join([
            "hostname core-rtr-01",
            "aaa new-model",
            "radius server VAULT",
            "ip ssh version 2",
            "ntp server 103.28.120.10",
            "logging host 203.96.190.80",
            "snmp-server community Str0ngV@ultRO RO 10",
            "line vty 0 4",
            " transport input ssh",
        ])
        meta = {"id": 1, "name": "core-rtr-01", "ip": "10.0.0.1", "device_type": "cisco_ios", "file": "a.txt"}
        findings = compliance.audit_config(meta, cfg, secret_masking.mask(cfg))
        self.assertEqual(len(findings), 6)
        self.assertTrue(all(f["passed"] for f in findings))
        summary = compliance.summarize_compliance([findings], devices_without_backup=0)
        self.assertEqual((summary["score_pct"], summary["passed"], summary["critical"], summary["warning"]),
                         (100.0, 6, 0, 0))

    def test_huawei_insecure_config_flags_telnet_weak_snmp_and_hides_secrets(self):
        cfg = "\n".join([
            "sysname Training-Room-AS-04",
            "snmp-agent community read simple public",
            "user-interface vty 0 4",
            " protocol inbound all",
        ])
        masked = secret_masking.mask(cfg)
        meta = {"id": 5, "name": "Training-Room-AS-04", "ip": "10.252.0.149", "device_type": "huawei", "file": "b.txt"}
        findings = compliance.audit_config(meta, cfg, masked)
        by_id = {f["rule_id"]: f for f in findings}
        self.assertEqual(by_id["no-telnet"]["severity"], "critical")
        self.assertIn("protocol inbound all", by_id["no-telnet"]["snippet"])
        self.assertEqual(by_id["no-weak-snmp"]["severity"], "critical")
        self.assertIn("hidden", by_id["no-weak-snmp"]["snippet"].lower())
        self.assertFalse(by_id["aaa-radius"]["passed"])
        self.assertFalse(by_id["syslog-enabled"]["passed"])
        self.assertFalse(by_id["ntp-enabled"]["passed"])
        self.assertFalse(by_id["ssh-v2"]["passed"])

        summary = compliance.summarize_compliance([findings], devices_without_backup=2)
        self.assertEqual((summary["critical"], summary["warning"], summary["passed"], summary["devices_without_backup"]),
                         (2, 4, 0, 2))
        self.assertEqual(summary["findings"][0]["severity"], "critical")

    def test_juniper_and_mikrotik_patterns(self):
        junos = "\n".join([
            "set system services ssh protocol-version v2",
            "set system ntp server 103.28.120.10",
            "set system syslog host 203.96.190.80 any notice",
            "set system radius-server 203.96.190.80 secret \"$9$xyz\"",
        ])
        f1 = compliance.audit_config({"id": 2, "name": "j1", "ip": "10.0.0.2"}, junos, secret_masking.mask(junos))
        self.assertTrue(all(f["passed"] for f in f1))

        ros = "\n".join([
            "/ip service set telnet disabled=no",
            "/snmp community add name=private addresses=0.0.0.0/0",
            "/radius add service=login address=203.96.190.80 secret=mysec",
        ])
        f2 = {f["rule_id"]: f for f in compliance.audit_config({"id": 3, "name": "m1", "ip": "10.0.0.3"}, ros, secret_masking.mask(ros))}
        self.assertFalse(f2["no-telnet"]["passed"])
        self.assertFalse(f2["no-weak-snmp"]["passed"])
        self.assertTrue(f2["aaa-radius"]["passed"])


if __name__ == "__main__":
    unittest.main()
