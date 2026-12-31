from unittest import TestCase
from domain.snmp.config_inventory import inventory, port_key


class ConfigInventoryTests(TestCase):
    def test_inactive_junos_leaf_and_parent_do_not_create_bindings(self):
        text = """interfaces { ge-0/0/0 { unit 0 { family inet {
          inactive: address 10.1.2.3/24;
          address 10.1.2.4/24;
        } } inactive: unit 2 { family inet { address 10.1.2.5/24; } } } }"""
        rows = [r.prefix for r in inventory(text, "juniper_junos") if r.ownership == "assigned"]
        self.assertEqual(rows, ["10.1.2.4/32"])

    def test_wide_nested_groups_keep_all_hosts_and_stop_cycles(self):
        text = "".join(f"object-group network H{i}\n network-object host 192.0.2.{i}\n!\n"
                       for i in range(1, 26))
        text += "object-group network ROOT\n" + "".join(f" group-object H{i}\n" for i in range(1, 26))
        text += " group-object SUB\nobject-group network SUB\n group-object ROOT\n group-object H1\n"
        text += "access-list OUTSIDE extended permit ip object-group ROOT any\n"
        hosts = [r.prefix for r in inventory(text, "cisco_ios") if r.protocol == "Access List"]
        self.assertEqual(hosts, [f"192.0.2.{i}/32" for i in range(1, 26)])

    def test_vendor_bindings_are_hosts_with_context(self):
        for vendor, text, port, context in (
            (
                "cisco_ios",
                "interface GigabitEthernet0/1.4\n vrf forwarding blue\n ip address 10.1.2.3 255.255.255.0 secondary",
                "Gi0/1.4",
                "blue",
            ),
            (
                "huawei",
                "interface Vlanif12\n ip binding vpn-instance RED\n ip address 10.1.2.3 24 sub",
                "Vlanif12",
                "RED",
            ),
            (
                "juniper_junos",
                "set interfaces ge-0/0/0 unit 20 family inet address 10.1.2.3/24\nset routing-instances north interface ge-0/0/0.20",
                "ge-0/0/0.20",
                "north",
            ),
            (
                "juniper_junos",
                "interfaces { ge-0/0/0 { unit 20 { family inet { address 10.1.2.3/24; } } } }",
                "ge-0/0/0.20",
                "",
            ),
            (
                "mikrotik_routeros",
                '/ip address\nadd address=10.1.2.3/24 interface=bridge1 comment="Main office"\n/ip vrf\nadd interfaces=bridge1 name=blue',
                "bridge1",
                "blue",
            ),
            ("bdcom", "interface VLAN 6\n ip address 10.1.2.3 255.255.255.0", "Vlan6", ""),
            ("arista_eos", "interface Ethernet2\n vrf member dept\n ip address 10.1.2.3/24", "Eth2", "dept"),
            (
                "hp_comware",
                "interface Vlan-interface10\n ip binding vpn-instance lab\n ip address 10.1.2.3 24",
                "Vlan10",
                "lab",
            ),
            (
                "fortinet",
                'config system interface\n edit "port1"\n set ip 10.1.2.3 255.255.255.0\n next\nend',
                "port1",
                "",
            ),
        ):
            with self.subTest(vendor=vendor):
                (item,) = inventory(text, vendor)
                self.assertEqual(
                    (item.prefix, item.details["length"], item.ownership), ("10.1.2.3/32", 24, "assigned")
                )
                self.assertEqual((port_key(item.interface), item.context), (port_key(port), context))

    def test_shared_ips_and_descriptions(self):
        rows = list(
            inventory("""interface Vlan4
 description Primary
 ip address 10.0.0.1/24
 standby 4 ip 10.0.0.254
 vrrp 5 ip 10.0.0.253
!
interface Loopback0
 ipv6 address 2001:db8::a/128
 description Anycast DNS
!
interface Management1
 ip address 10.8.0.1/24""")
        )
        self.assertEqual([r.ownership for r in rows], ["assigned", "shared", "shared", "shared", "assigned"])
        self.assertEqual(rows[-1].description, "")

    def test_forward_objects_and_route_policy_are_references(self):
        rows = list(
            inventory("""ip access-list extended EDGE
 10 remark Students
 20 deny tcp object-group WIFI host 198.51.100.2 eq 443
 30 permit ip any host 203.0.113.5
!
object-group network WIFI
 network-object 10.8.0.0 255.255.0.0
!
ip prefix-list ALLOWED seq 10 permit 10.8.0.0/16 le 24
route-map EXPORT permit 10
 match ip address prefix-list ALLOWED""")
        )
        self.assertFalse(any(r.ownership for r in rows))
        acl = [r for r in rows if r.protocol == "Access List"]
        src = next(r for r in acl if r.details["role"] == "Source")
        self.assertEqual(
            (src.details["name"], src.details["rule"], src.details["action"], src.description),
            ("EDGE", "20", "deny", "Students"),
        )
        self.assertEqual(src.prefix, "10.8.0.0/16")
        self.assertEqual(next(r for r in acl if r.details["rule"] == "30").description, "")
        self.assertEqual([r.prefix for r in rows if r.protocol == "Route Policy"], ["10.8.0.0/16"])

    def test_bgp_as_and_family_and_no_credentials(self):
        rows = list(
            inventory("""router bgp 64500
 address-family ipv6 vrf CORP
 neighbor 2001:db8::1 remote-as 64501
 neighbor 2001:db8::1 description Research peer
 neighbor 2001:db8::1 password 7 SENSITIVE
 network 2001:db8:10::/48
!
ip route 10.1.0.0 255.255.0.0 192.0.2.9 name password SENSITIVE""")
        )
        self.assertNotIn("SENSITIVE", str(rows))
        peer = next(r for r in rows if r.protocol == "BGP Neighbor")
        self.assertEqual((peer.context, peer.description), ("CORP", "Research peer"))
        self.assertEqual(
            (peer.details["local_as"], peer.details["remote_as"], peer.details["family"]),
            ("64500", "64501", "ipv6 vrf CORP"),
        )
        self.assertFalse(any(r.ownership for r in rows))

    def test_named_objects_cannot_leak_between_namespaces(self):
        rows = list(
            inventory("""object network TENANT
 host 203.0.113.7
!
ip prefix-list TENANT permit 192.0.2.0/24
route-map FILTER permit 10
 match ip address prefix-list TENANT
!
access-list EDGE extended permit ip object TENANT any
ip nat pool TEST 198.51.100.10 198.51.100.20 netmask 255.255.255.0
interface Vlan9
 hsrp 9
  ip 198.51.100.1""")
        )
        self.assertEqual([r.prefix for r in rows if r.protocol == "Route Policy"], ["192.0.2.0/24"])
        self.assertEqual([r.prefix for r in rows if r.protocol == "Access List"], ["203.0.113.7/32"])
        self.assertEqual([r.ownership for r in rows if r.ownership], ["shared"])
        (pool,) = [r for r in rows if r.protocol == "NAT"]
        self.assertEqual((pool.details["first"], pool.details["last"]), ("198.51.100.10", "198.51.100.20"))

    def test_malformed_operands_do_not_discard_other_assignments(self):
        rows = list(inventory("""ip nat pool BAD 10.2.0.2 10.2.0.1 netmask 255.255.255.0
ip ip-prefix BAD permit 10.0.0.0 99
interface Vlan2
 ip address 10.2.0.1/24
"""))
        self.assertEqual([row.prefix for row in rows], ["10.2.0.1/32"])

    def test_byte_input_literals_are_not_ownership_or_unknown_command_text(self):
        from domain.snmp.config_inventory import indexed_inventory
        text = ("! " + "x" * 20000 + "\r\nntp server 2001:0db8::A\r\n"
                "custom address=203.0.113.1,203.0.113.2\n"
                "username test password 192.0.2.1\n"
                "snmp-server community 192.0.2.2\n"
                "-----BEGIN PRIVATE KEY-----\n10.0.0.1\n-----END PRIVATE KEY-----\n"
                "interface Vlan2\n ip address 10.2.0.1/24\n")
        rows = list(indexed_inventory(text.encode()))
        self.assertEqual([r.prefix for r in rows], [
            "10.2.0.1/32", "2001:db8::a/128", "203.0.113.1/32", "203.0.113.2/32"
        ])
        self.assertTrue(all(not r.ownership and set(r.details) == {"number"} for r in rows[1:]))

    def test_nested_fortios_ipv6_and_secondary_keep_parent_interface_and_source_line(self):
        from domain.snmp.config_inventory import indexed_inventory
        rows = list(indexed_inventory("""config system interface
 edit "port1"
 set ip 10.40.0.1 255.255.255.0
 config secondaryip
  edit 1
  set ip 10.50.0.1 255.255.255.0
  next
 end
 config ipv6
  set ip6-address 2001:db8::1/64
 end
 set vrf 4
 next
end
config system snmp community
 edit 1
 set name "192.0.2.88"
 next
end""", "fortinet"))
        self.assertEqual([(r.prefix, r.details["number"]) for r in rows], [
            ("10.40.0.1/32", 3), ("10.50.0.1/32", 6), ("2001:db8::1/128", 10)
        ])
        self.assertTrue(all(r.interface == "port1" and r.context == "4" for r in rows))
