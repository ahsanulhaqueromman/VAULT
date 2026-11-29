import unittest

from domain.backups.secret_masking import MASK, mask


class SecretMaskingTests(unittest.TestCase):
    def hidden(self, line, secret):
        out = mask(line)
        self.assertNotIn(secret, out, out)
        self.assertIn(MASK, out)
        return out

    def kept(self, line):
        self.assertEqual(mask(line), line)

    def test_cisco(self):
        self.hidden("enable secret 9 $9$abcDEF123", "$9$abcDEF123")
        self.hidden("username admin privilege 15 password 7 0822455D0A16", "0822455D0A16")
        self.hidden("snmp-server community S3cretRO RO 10", "S3cretRO")
        self.hidden("tacacs-server key 7 104D000A0618", "104D000A0618")
        self.hidden(" key 7 104D000A0618", "104D000A0618")
        self.hidden(" neighbor 10.0.0.1 password 7 1511021F0725", "1511021F0725")
        self.hidden("crypto isakmp key MyPsk address 0.0.0.0", "MyPsk")
        self.hidden(" ip ospf message-digest-key 1 md5 7 0007421507", "0007421507")
        self.hidden("snmp-server user mon grp v3 auth sha AuthPass1 priv aes 128 PrivPass1", "AuthPass1")
        self.hidden("snmp-server user mon grp v3 auth sha AuthPass1 priv aes 128 PrivPass1", "PrivPass1")

    def test_huawei(self):
        self.hidden(" local-user admin password irreversible-cipher $1a$xyz$", "$1a$xyz$")
        self.hidden("snmp-agent community read cipher %^%#abc%^%#", "%^%#abc%^%#")
        self.hidden(" radius-server shared-key cipher %^%#q1%^%#", "%^%#q1%^%#")

    def test_juniper_fortinet_mikrotik(self):
        self.hidden('set system root-authentication encrypted-password "$6$salt$hash"', "$6$salt$hash")
        self.hidden('    secret "$9$AbCdE"; ## SECRET-DATA', "$9$AbCdE")
        self.hidden("set snmp community public authorization read-only", "public")
        self.hidden("    set password ENC AK1abcdef", "AK1abcdef")
        self.hidden("/user add name=ops password=Hunter22 group=full", "Hunter22")

    def test_private_key_block(self):
        text = "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nxyz\n-----END RSA PRIVATE KEY-----\nb"
        out = mask(text)
        self.assertNotIn("MIIEow", out)
        self.assertTrue(out.startswith("a\n") and out.endswith("\nb"))

    def test_ordinary_lines_untouched(self):
        for line in ("service password-encryption", "interface GigabitEthernet0/1", " ip address 10.0.0.1 255.0.0.0",
                     "key chain OSPF-KEYS", "crypto key generate rsa modulus 2048", "hostname core-sw",
                     " set community 65000:100 additive", "aaa authentication login default group tacacs+ local"):
            self.kept(line)


if __name__ == "__main__":
    unittest.main()
