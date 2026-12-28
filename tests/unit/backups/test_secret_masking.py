import unittest

from domain.backups.secret_masking import MASK, mask, mask_lines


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
        self.hidden("username admin remark <hidden> secret 9 $9$RealHash1", "$9$RealHash1")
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

    def test_ike_keys_with_qualifiers(self):
        self.hidden('set security ike policy P pre-shared-key ascii-text "$9$abcDEF"', "$9$abcDEF")
        self.hidden('            pre-shared-key ascii-text "$9$abcDEF"; ## SECRET-DATA', "$9$abcDEF")
        self.hidden("  pre-shared-key local Cisc0Psk!", "Cisc0Psk!")
        self.hidden("  pre-shared-key remote R3mote!", "R3mote!")
        self.hidden("  pre-shared-key Plain1", "Plain1")
        self.hidden("ntp authentication-key 1 md5 NtpK3y 7", "NtpK3y")
        self.hidden("ntp authentication-key 1 md5 121A0C041104 7", "121A0C041104")

    def test_snmp_communities_everywhere(self):
        self.hidden("snmp-server host 10.1.1.1 version 2c MyComm123", "MyComm123")
        self.hidden("snmp-server host 10.1.1.1 MyComm123", "MyComm123")
        self.hidden("snmp-server host 10.1.1.1 informs version 2c MyComm123 udp-port 162", "MyComm123")
        self.hidden("snmp-server host 10.1.1.1 vrf MGMT version 1 MyComm123", "MyComm123")
        self.hidden("snmp-server host 10.1.1.1 vrf MGMT traps version 2c MyComm123", "MyComm123")
        self.hidden("snmp-server host 10.1.1.1 vrf MGMT informs MyComm123", "MyComm123")
        self.hidden("    community public {", "public")
        self.hidden("+ community MySecret {", "MySecret")
        self.hidden('password "abc\\"def"', "def")
        self.hidden("-----BEGIN RSA PRIVATE KEY-----MIIEowABC-----END RSA PRIVATE KEY-----", "MIIEowABC")
        self.hidden("/snmp community add addresses=10.0.0.0/8 name=Comm0nity", "Comm0nity")
        self.hidden("add name=Comm0nity addresses=10.0.0.0/8 read-access=yes", "Comm0nity")
        self.hidden("set [ find default=yes ] addresses=10.0.0.0/8 name=Comm0nity", "Comm0nity")
        self.hidden("add authentication-password=AuthP4ss name=v3user security=private", "AuthP4ss")
        self.hidden("snmp-agent target-host trap address udp-domain 1.1.1.1 params securityname cipher %^%#XYZ%^%#",
                    "%^%#XYZ%^%#")
        self.hidden("snmp-agent target-host trap address udp-domain 1.1.1.1 params securityname Comm0n v2c",
                    "Comm0n")
        # SNMPv3 target: the word after "version 3" is the security level, not a secret
        self.kept("snmp-server host 10.1.1.1 version 3 priv monuser")

    def test_xml_and_json_output(self):
        self.hidden("<encrypted-password>$6$salt$hash</encrypted-password>", "$6$salt$hash")
        self.hidden("    <ascii-text>$9$AbCdE</ascii-text>", "$9$AbCdE")
        self.hidden('"encrypted-password" : "$6$salt$hash",', "$6$salt$hash")
        self.hidden('{"secret": "$9$AbCdE"}', "$9$AbCdE")
        self.kept('"host-name" : "core-rtr",')
        self.kept("<name>core-rtr</name>")

    def test_private_key_block(self):
        text = "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nxyz\n-----END RSA PRIVATE KEY-----\nb"
        out = mask(text)
        self.assertNotIn("MIIEow", out)
        self.assertNotIn("xyz", out)
        self.assertEqual(len(out.split("\n")), len(text.split("\n")))
        self.assertTrue(out.startswith("a\n") and out.endswith("\nb"))

    def test_private_key_in_change_report_preview(self):
        out = mask_lines(["+ -----BEGIN PRIVATE KEY-----", "+ MIIEvQIBADAN", "+ Zm9vYmFy",
                          "+ -----END PRIVATE KEY-----", "+ hostname r1"])
        self.assertNotIn("MIIEvQIBADAN", " ".join(out))
        self.assertNotIn("Zm9vYmFy", " ".join(out))
        self.assertEqual(out[1], "+ " + MASK)
        self.assertEqual(out[-1], "+ hostname r1")
        # a preview cut off before END still hides everything after BEGIN
        self.assertNotIn("MIIE", " ".join(mask_lines(["- -----BEGIN EC PRIVATE KEY-----", "- MIIEcut"])))

    def test_ordinary_lines_untouched(self):
        for line in ("service password-encryption", "interface GigabitEthernet0/1", " ip address 10.0.0.1 255.0.0.0",
                     "key chain OSPF-KEYS", "crypto key generate rsa modulus 2048", "hostname core-sw",
                     " set community 65000:100 additive", "aaa authentication login default group tacacs+ local",
                     "/interface ethernet set [ find default-name=ether1 ] name=uplink",
                     "/ip address add address=10.0.0.1/24 interface=ether1", "/snmp community",
                     "set community MYCOMM members 65000:100"):
            self.kept(line)

    def test_vendor_keys_forti_huawei_mikrotik_juniper_and_orphan_pem(self):
        # Orphan PEM tail (no BEGIN header seen because search/diff started mid-block)
        pem_out = mask_lines(["  base64KeyBodyLine==", "-----END PRIVATE KEY-----"])
        self.assertNotIn("base64KeyBodyLine==", pem_out[0])
        self.assertIn(MASK, pem_out[0])

        # FortiOS multiline SNMP community block
        forti = mask_lines([
            "config system snmp community",
            "    edit 1",
            "        set name MyFortiComm",
            "    next",
            "end",
        ])
        self.assertNotIn("MyFortiComm", "\n".join(forti))

        # MikroTik compact /snmp community block + private/preshared keys
        mt = mask_lines([
            "/snmp community",
            "add addresses=10.0.0.0/8 name=CompactRO",
            "add name=v3u private-key=PrivKey99 preshared-key=PskKey99",
        ])
        joined_mt = "\n".join(mt)
        for sec in ("CompactRO", "PrivKey99", "PskKey99"):
            self.assertNotIn(sec, joined_mt)

        # Huawei, Comware, Juniper, Cisco variants
        self.hidden("snmp-agent usm-user v3 u authentication-mode sha256 cipher HwAuth1", "HwAuth1")
        self.hidden("snmp-agent usm-user v3 u privacy-mode aes128 cipher HwPriv1", "HwPriv1")
        self.hidden("radius-server shared-key-cipher HwShared1", "HwShared1")
        self.hidden("super password level 3 cipher CwSuper1", "CwSuper1")
        self.hidden("password hash CwHash1", "CwHash1")
        self.hidden("set snmp v3 usm local-engine user u privacy-key JnpPriv1", "JnpPriv1")
        self.hidden("enable password level 15 7 094F471A1A0A", "094F471A1A0A")
        self.hidden("ntp authentication-key 1 hmac-sha2-256 NtpHmac1", "NtpHmac1")
        self.hidden("snmp-server host 10.1.1.1 version 2c udp-port 162 PortComm1", "PortComm1")

    def test_nested_fortios_snmp_and_additional_vendor_gaps(self):
        forti_nested = mask_lines([
            "config system snmp community",
            "    edit 1",
            "        set name CommOne11",
            "        config hosts",
            "            edit 1",
            "                set ip 10.0.0.1 255.255.255.255",
            "            next",
            "        end",
            "    next",
            "    edit 2",
            "        set name CommTwo22",
            "    next",
            "end",
        ])
        joined_f = "\n".join(forti_nested)
        self.assertNotIn("CommOne11", joined_f)
        self.assertNotIn("CommTwo22", joined_f)

        self.hidden("    set auth-pwd ENC AuthHash1", "AuthHash1")
        self.hidden("    set priv-pwd ENC PrivHash1", "PrivHash1")
        self.hidden("    set md5-key ENC Md5Hash1", "Md5Hash1")
        self.hidden("    set authkey ENC AuthKeyHash1", "AuthKeyHash1")
        self.hidden("    set key ENC KeyHash1", "KeyHash1")
        self.hidden("snmp-agent community read simple SimpleComm1", "SimpleComm1")
        self.hidden("snmp-agent target-host trap address udp-domain 1.1.1.1 params securityname simple SimpleTrap1", "SimpleTrap1")
        self.hidden("snmp-agent usm-user v3 u authentication-mode hmac-sha2-256 cipher HmacAuth1", "HmacAuth1")
        self.hidden("snmp-agent usm-user v3 u authentication-mode sha simple HwSimpleAuth1", "HwSimpleAuth1")
        self.hidden(" key authentication cipher CwAuthKey1", "CwAuthKey1")
        self.hidden(" key accounting cipher CwAcctKey1", "CwAcctKey1")
        self.hidden(" ospf authentication-mode md5 1 cipher OspfKey1", "OspfKey1")
        self.hidden("snmp-server host inside 10.1.1.1 community AsaComm1 version 2c", "AsaComm1")
        self.hidden("ntp authentication-key 1 md5 7 NtpType7Key1", "NtpType7Key1")
        self.hidden("snmp-server user mon grp v3 auth sha 7 SnmpV3Auth7 priv aes 7 SnmpV3Priv7", "SnmpV3Auth7")
        self.hidden("snmp-server user mon grp v3 auth sha 7 SnmpV3Auth7 priv aes 7 SnmpV3Priv7", "SnmpV3Priv7")
        self.hidden("/routing bgp connection add tcp-md5-key=BgpMd5Secret", "BgpMd5Secret")
        self.hidden(" standby 1 authentication text HsrpSecret1", "HsrpSecret1")


if __name__ == "__main__":
    unittest.main()
