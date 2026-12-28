import unittest

from domain.backups import ip_search
from domain.shared.errors import ValidationError

CISCO = """hostname edge
interface GigabitEthernet0/0.1235
 description campus
 encapsulation dot1Q 1235
 ip address 192.0.2.33 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip vrf forwarding BLUE
!
interface Vlan20
 ip address 192.0.2.34 255.255.255.0 secondary
!
ip route 192.0.2.0 255.255.255.0 198.51.100.1
access-list 101 permit ip 192.0.2.0 0.0.0.255 any
description not an assignment 192.0.2.330
"""
HUAWEI = """interface Eth-Trunk100.1235
 dot1q termination vid 1235
 ip binding vpn-instance BLUE
 ip address 192.0.2.33 255.255.255.0
#
ip route-static 192.0.2.0 24 198.51.100.2
"""
JUNOS = """set interfaces ge-0/0/0 unit 1235 vlan-id 1235
set interfaces ge-0/0/0 unit 1235 family inet address 192.0.2.33/24
set routing-instances BLUE interface ge-0/0/0.1235
set routing-options static route 192.0.2.0/24 next-hop 198.51.100.3
"""
MIKROTIK = """/interface vlan
add interface=ether1 name=campus vlan-id=1235
/ip address
add address=192.0.2.33/24 interface=campus
add address=192.0.2.34/24 disabled=yes interface=campus
/ip vrf
add interfaces=campus name=BLUE
/ip route
add dst-address=192.0.2.0/24 gateway=198.51.100.4
"""
FORTI = """config system interface
    edit "port3"
        set vdom "root"
        set vrf 2
        set ip 192.0.2.33 255.255.255.0
        set vlanid 1235
    next
end
config router static
    edit 1
        set dst 192.0.2.0 255.255.255.0
        set gateway 198.51.100.5
    next
end
"""
JUNOS_HIER = """interfaces {
 ge-0/0/0 {
  unit 1235 {
   vlan-id 1235;
   family inet {
    address 192.0.2.33/24;
   }
  }
 }
}
routing-instances {
 BLUE {
  interface ge-0/0/0.1235;
 }
}
"""

class IPSearchTests(unittest.TestCase):
    def test_multi_vendor_assignments_source_and_vrf(self):
        for cfg,expected_if,expected_vrf,line in [
            (CISCO,"GigabitEthernet0/0.1235","BLUE",5),
            (HUAWEI,"Eth-Trunk100.1235","BLUE",4),
            (JUNOS,"ge-0/0/0.1235","BLUE",2),
            (MIKROTIK,"campus","BLUE",4),
            (FORTI,"port3","root:2",5),
            (JUNOS_HIER,"ge-0/0/0.1235","BLUE",6)]:
            with self.subTest(iface=expected_if):
                out=list(ip_search.find_matches(cfg,ip_search.parse_query("192.0.2.33","exact")))
                assigned=[r for r in out if r["kind"]=="assigned"]
                self.assertEqual(len(assigned),1)
                r=assigned[0]
                self.assertEqual((r["interface"],r["vrf"],r["vlan"],r["line"],r["address"],r["network"]),
                                 (expected_if,expected_vrf,"1235",line,"192.0.2.33","192.0.2.0/24"))
                self.assertEqual(r["relation"],"exact host")

    def test_network_relations_and_no_substring_false_positive(self):
        exact=list(ip_search.find_matches(CISCO,ip_search.parse_query("192.0.2.3","exact")))
        self.assertEqual(exact,[])
        matches=list(ip_search.find_matches(CISCO,ip_search.parse_query("192.0.2.0/24","contained")))
        self.assertTrue(any(r["kind"]=="route" and r["network"]=="192.0.2.0/24" for r in matches))
        self.assertTrue(any(r["kind"]=="acl" and r["network"]=="192.0.2.0/24" for r in matches))
        self.assertTrue(any(r["kind"]=="assigned" and r["address"]=="192.0.2.33" for r in matches))
        overlap=list(ip_search.find_matches(CISCO,ip_search.parse_query("192.0.2.128/25","overlap")))
        self.assertTrue(any(r["kind"]=="assigned" and r["relation"]=="network contains query" for r in overlap))
        self.assertFalse(any(r["address"]=="255.255.255.0" for r in matches))
        ipv6=list(ip_search.find_matches(CISCO,ip_search.parse_query("2001:db8:1::/64","contained")))
        self.assertEqual(ipv6[0]["address"],"2001:db8:1::1")
        with self.assertRaises(ValidationError):
            ip_search.parse_query("192.0.2.999","exact")

    def test_direct_ip_and_cidr_exclude_covering_routes_but_keep_matching_operands(self):
        broad = (
            "deny ip any 10.0.0.0 0.255.255.255\n"
            "ip route 0.0.0.0 0.0.0.0 192.0.2.1\n"
            "ip prefix-list DEFAULT-OUT seq 10 permit 0.0.0.0/0\n"
            "ip route 10.10.0.0 255.255.0.0 192.0.2.1\n"
            "ipv6 route ::/0 2001:db8::1\n"
        )
        cfg = broad + (
            "interface Vlan10\n ip address 10.10.10.22 255.255.0.0\n"
            " ipv6 address 2001:db8:10::2/64\n!\n"
            "ip route 10.10.10.128 255.255.255.128 192.0.2.1\n"
            "ip route 0.0.0.0 0.0.0.0 10.10.10.11\n"
            "deny ip any 10.10.10.0 0.0.0.255\n"
            "ip prefix-list CORE permit 10.10.10.0/24\n"
        )
        for raw, expected in (
            ("10.10.10.0/24", [7, 10, 11, 12, 13]),
            ("10.10.10.22", [7]), ("10.10.10.22/32", [7]),
            ("10.10.10.11", [11]), ("10.10.10.99", []),
            ("2001:db8:10::/64", [8]), ("2001:db8:10::2", [8]),
        ):
            with self.subTest(raw=raw):
                query = ip_search.parse_query(raw, "direct")
                self.assertEqual([row["line"] for row in ip_search.find_matches(cfg, query)], expected)
                self.assertFalse(ip_search.candidate_may_match(query, ip_search.candidate_facts(broad)))
                self.assertEqual(ip_search.candidate_may_match(query, ip_search.candidate_facts(cfg)), bool(expected))
        host = ip_search.parse_query("10.10.10.22/24", "direct")
        self.assertEqual(next(ip_search.find_matches(cfg, host))["relation"], "exact assigned host, different prefix")
        for raw in ("10.10", "10.10.", ".10.11", "10.10.10"):
            self.assertEqual(list(ip_search.find_matches(cfg, ip_search.parse_query(raw, "direct"))),
                             list(ip_search.find_matches(cfg, ip_search.parse_query(raw, "auto"))))

    def test_reference_not_assignment_and_disabled_mikrotik(self):
        config="description 192.0.2.33\nrouter bgp 65000\n neighbor 192.0.2.33 remote-as 65001\n"
        self.assertTrue(all(r["kind"]=="reference" for r in ip_search.find_matches(config,ip_search.parse_query("192.0.2.33","exact"))))
        disabled=list(ip_search.find_matches(MIKROTIK,ip_search.parse_query("192.0.2.34","exact")))
        self.assertTrue(disabled[0]["disabled"])
        wrapped="/ip address\nadd address=192.0.2.33/24 \\\n    interface=ether1\n"
        records=list(ip_search.find_matches(wrapped,ip_search.parse_query("192.0.2.33","exact")))
        self.assertEqual((records[0]["kind"],records[0]["interface"],records[0]["line"]),("assigned","ether1",2))

    def test_digest_numbered_line(self):
        line=" ip address 192.0.2.33 255.255.255.0"
        self.assertEqual(ip_search.line_digest(line),ip_search.line_digest(line))
        self.assertNotEqual(ip_search.line_digest(line),ip_search.line_digest(line+" changed"))

    def test_vrf_ambiguity_ipv6_and_duplicate_special_addresses(self):
        cfg="interface Vlan12\n ip address 192.0.2.33 255.255.255.0\n vrf forwarding BLUE\n vrf forwarding RED\n!"
        row=list(ip_search.find_matches(cfg,ip_search.parse_query("192.0.2.33")))[0]
        self.assertEqual((row["vrf"],row["vrf_source"]),("unknown","unknown/ambiguous"))
        self.assertIsNone(ip_search.duplicate_key(row))
        q=ip_search.parse_query("2001:db8:1::11","exact")
        self.assertEqual(list(ip_search.find_matches(CISCO,q)),[])
        self.assertEqual(ip_search.parse_query("192.0.2.33/24","exact").text,"192.0.2.0/24")
        for address in ("127.0.0.1","fe80::1","::1","0.0.0.0"):
            self.assertIsNone(ip_search.duplicate_key({"kind":"assigned","disabled":False,"interface":"loopback","vrf":"default","address":address}))

    def test_partial_ipv4_prefix_normalizes_network_and_matches_only_octet_range(self):
        for raw,expected in [("10","10.0.0.0/8"),("10.","10.0.0.0/8"),("10.10","10.10.0.0/16"),("10.10.","10.10.0.0/16"),("10.10.10","10.10.10.0/24"),("10.10.10.","10.10.10.0/24"),("0","0.0.0.0/8"),("255.255.255","255.255.255.0/24")]:
            with self.subTest(raw=raw):
                self.assertEqual(ip_search.parse_query(raw,"contained").text,expected)
        for invalid in ("10..10","10.10..","10.10.10.10.","256.10","10.256.10","010.10","+10.10","10.10/16","10. 10","10.10x","10..",".10","10.10.10.10.10"):
            with self.subTest(invalid=invalid),self.assertRaises(ValidationError):
                ip_search.parse_query(invalid,"contained")
        cfg="interface Vlan10\n ip address 10.10.10.33 255.255.255.0\n ip address 10.10.20.33 255.255.255.0\n ip address 10.100.10.33 255.255.255.0\n ip address 100.10.10.33 255.255.255.0\n!\nip route 10.10.10.0 255.255.255.0 192.0.2.1\nip route 10.10.0.0 255.255.0.0 192.0.2.1\n"
        def hits(raw,relation): return list(ip_search.find_matches(cfg,ip_search.parse_query(raw,relation)))
        self.assertEqual({r["address"] for r in hits("10.10","contained") if r["kind"]=="assigned"},{"10.10.10.33","10.10.20.33"})
        self.assertEqual({r["address"] for r in hits("10.10.10","contained") if r["kind"]=="assigned"},{"10.10.10.33"})
        self.assertTrue(any(r["relation"]=="network contains query" and r["kind"]=="route" for r in hits("10.10.10.0/24","overlap")))
        self.assertTrue(all(r["address"].startswith("10.10.10.") for r in hits("10.10.10","exact")))
        self.assertTrue(all(r["network"]=="10.10.10.0/24" for r in hits("10.10.10.0/24","exact")))
        self.assertEqual(ip_search.parse_query("10.10.10.33").text,"10.10.10.33")
        self.assertEqual(ip_search.parse_query("10.10.10.33/24").text,"10.10.10.0/24")
        self.assertEqual(ip_search.parse_query("2001:db8::/32").text,"2001:db8::/32")

    def test_auto_prefix_suffix_and_containing_networks(self):
        cfg="interface Vlan10\n ip address 10.10.3.4 255.255.255.0\n ip address 192.0.10.10 255.255.255.0\n ip address 110.10.3.4 255.255.255.0\n ip address 192.0.110.10 255.255.255.0\n ip address 10.10.10.9 255.255.255.0\n ip address 192.10.10.10 255.255.255.0\n!\nip route 10.0.0.0 255.0.0.0 192.0.2.1\n"
        def hits(q): return list(ip_search.find_matches(cfg,ip_search.parse_query(q,"auto")))
        both=hits("10.10")
        self.assertEqual({r["address"] for r in both if r["kind"]=="assigned"},{"10.10.3.4","192.0.10.10","10.10.10.9","192.10.10.10"})
        self.assertEqual({r["address"] for r in hits("10.10.10") if r["kind"]=="assigned"},{"10.10.10.9","192.10.10.10"})
        self.assertEqual({r["address"] for r in hits(".10.10") if r["kind"]=="assigned"},{"192.0.10.10","192.10.10.10"})
        self.assertFalse(any(r["kind"]=="route" for r in hits(".10.10")))
        self.assertEqual({r["address"] for r in hits("10.10.") if r["kind"]=="assigned"},{"10.10.3.4","10.10.10.9"})
        self.assertFalse(any(r["relation"]=="network contains query" for r in both))
        self.assertTrue(any(r["relation"]=="network contains IP" for r in hits("10.10.3.4")))
        self.assertTrue(any(r["relation"]=="exact host" for r in hits("10.10.3.4")))
        self.assertTrue(any(r["relation"]=="network contains query" for r in hits("10.10.0.0/16")))
        for raw in (".10.10.","10..10","10.256","010.10",".10.10.10.10"):
            with self.assertRaises(ValidationError): ip_search.parse_query(raw,"auto")

    def test_single_octet_matches_prefix_only_and_host_bit_cidr(self):
        cfg="description number 10 110 11 111\ninterface Vlan1\n ip address 10.252.2.190 255.255.255.252\n ip address 10.252.2.189 255.255.255.252\n ip address 10.252.2.190 255.255.255.0\n ip address 110.1.1.10 255.255.255.0\n ip address 11.1.1.10 255.255.255.0\n!\nip route 10.252.0.0 255.255.0.0 192.0.2.1\n"
        def hits(q): return list(ip_search.find_matches(cfg,ip_search.parse_query(q,"auto")))
        self.assertEqual({r["address"] for r in hits("10") if r["kind"]=="assigned"},{"10.252.2.190","10.252.2.189"})
        self.assertEqual({r["address"] for r in hits("11") if r["kind"]=="assigned"},{"11.1.1.10"})
        self.assertFalse(any(r["line"]==1 or not r["address"].startswith("10.") for r in hits("10")))
        with self.assertRaises(ValidationError): ip_search.parse_query(".10","auto")
        q=ip_search.parse_query("10.252.2.190/30","auto")
        self.assertEqual((q.text,str(q.network),str(q.requested_host)),("10.252.2.190/30","10.252.2.188/30","10.252.2.190"))
        self.assertEqual({r["relation"] for r in hits(q.text) if r["address"]=="10.252.2.190"},{"exact assigned host/prefix","exact assigned host, different prefix"})
        self.assertTrue(any(r["address"]=="10.252.2.189" and r["relation"]=="host in searched block" for r in hits(q.text)))
        self.assertTrue(any(r["kind"]=="route" and r["relation"]=="network contains query" for r in hits(q.text)))

    def test_bgp_neighbors_router_id_and_network_masks_are_references(self):
        cfg="router bgp 65000\n neighbor 10.252.2.190 remote-as 65001\n bgp router-id 10.252.2.191\n network 10.252.2.188 mask 255.255.255.252\n!\nip route 10.0.0.0 255.0.0.0 10.252.2.190\naccess-list 10 permit 10.252.2.188 0.0.0.3\n#\nbgp 65002\n peer 10.252.2.190 as-number 65001\n ipv4-family unicast\n  network 10.252.2.188 30\n#\nset protocols bgp group core neighbor 10.252.2.190\n"
        out=list(ip_search.find_matches(cfg,ip_search.parse_query("10.252.2.190","auto")))
        self.assertTrue(any(r["line"]==2 and r["kind"]=="reference" and r["address"]=="10.252.2.190" for r in out))
        self.assertTrue(any(r["line"]==4 and r["kind"]=="reference" and r["network"]=="10.252.2.188/30" for r in out))
        self.assertTrue(any(r["line"]==12 and r["kind"]=="reference" and r["network"]=="10.252.2.188/30" for r in out))
        self.assertTrue(any(r["kind"]=="route" and r["address"]=="10.252.2.190" for r in out))
        self.assertTrue(any(r["kind"]=="acl" for r in out))
        self.assertFalse(any(ip_search.duplicate_key(r) is not None for r in out))
        router_id=list(ip_search.find_matches(cfg,ip_search.parse_query("10.252.2.191","exact")))
        self.assertTrue(any(r["line"]==3 and r["kind"]=="reference" for r in router_id))
        masks=list(ip_search.find_matches(cfg,ip_search.parse_query("255.255.255.252","exact")))
        self.assertEqual(masks,[])

    def test_candidate_index_matches_original_parser_for_all_query_modes(self):
        from domain.backups import secret_masking
        configs=[CISCO,HUAWEI,JUNOS,MIKROTIK,FORTI,JUNOS_HIER,
                 "router bgp 65001\n neighbor 10.10.10.190 remote-as 65000\n network 10.10.10.188 mask 255.255.255.252\n!\ninterface Vlan1\n ip address 10.10.10.190 255.255.255.252\n!\nip route 0.0.0.0 0.0.0.0 192.0.2.1\nsnmp-server community 198.18.100.1 RO\n"]
        for source in configs:
            for text in (source,secret_masking.mask(source)):
                facts=ip_search.candidate_facts(text)
                self.assertIsNotNone(facts)
                for raw in ("192.0.2.33","192.0.2.254","192.0.2.0/24","10","10.10","10.10.10",".10.10","10.10.","10.10.10.190/30","198.18.100.1","2001:db8::/32","fe80::1"):
                    query=ip_search.parse_query(raw,"auto")
                    collected=[]
                    matches=list(ip_search.find_matches(text,query,on_candidates=collected.append))
                    self.assertEqual(collected,[facts])
                    self.assertEqual(ip_search.candidate_may_match(query,facts),bool(matches),(raw,text))
                for relation in ("exact","contained","overlap"):
                    q=ip_search.parse_query("192.0.2.0/24",relation)
                    self.assertEqual(ip_search.candidate_may_match(q,facts),bool(list(ip_search.find_matches(text,q))))
        with self.assertRaises(ValueError):
            ip_search.candidate_may_match(ip_search.parse_query("10","auto"),[(4,2**32,-1,True)])
        collected=[]
        gen=ip_search.find_matches(CISCO,ip_search.parse_query("192.0.2","auto"),on_candidates=collected.append)
        next(gen);gen.close()
        self.assertEqual(collected,[])


class StrictPartialSeriesTests(unittest.TestCase):
    def test_partial_only_actual_token_octets_not_range_containment(self):
        cfg=(
            "ip route 0.0.0.0 0.0.0.0 192.0.2.1\n"
            "ip prefix-list DEFAULT permit 0.0.0.0/0\n"
            "ip prefix-list BOGON permit 10.0.0.0/8\n"
            "access-list 10 permit 10.0.0.0 0.255.255.255\n"
            "ip route 10.30.0.0 255.255.0.0 192.0.2.1\n"
            "interface Vlan30\n ip address 10.30.252.45 255.255.255.0\n!\n"
            "ip route 10.30.252.4 255.255.255.252 192.0.2.10\n"
            "router bgp 65000\n neighbor 172.10.30.252 remote-as 65001\n"
            " network 10.30.252.0 mask 255.255.255.0\n!\n"
            "access-list 11 permit 10.30.252.0 0.0.0.255\n"
            "ip route 110.30.252.0 255.255.255.0 192.0.2.1\n"
            "ip route 10.30.253.0 255.255.255.0 192.0.2.1\n"
            "ip route 172.110.30.252 255.255.255.255 192.0.2.1\n"
        )
        def hits(raw,relation="auto"):
            query=ip_search.parse_query(raw,relation)
            return list(ip_search.find_matches(cfg,query))
        prefix={"10.30.252.45","10.30.252.4","10.30.252.0"}
        suffix={"172.10.30.252"}
        self.assertEqual({r["address"] for r in hits("10.30.252")},prefix|suffix)
        self.assertEqual({r["address"] for r in hits("10.30.252.")},prefix)
        self.assertEqual({r["address"] for r in hits(".10.30.252")},suffix)
        self.assertTrue(all(r["kind"] in ("assigned","route","reference","acl") for r in hits("10.30.252")))
        self.assertFalse(any(r["relation"] in ("network contains query","network overlap") for r in hits("10.30.252")))
        for relation in ("exact","contained","overlap"):
            self.assertEqual({r["address"] for r in hits("10.30.252",relation)},prefix)
        self.assertTrue(any(r["address"]=="0.0.0.0" and r["relation"]=="network contains query" for r in hits("10.30.252.0/24")))
        self.assertTrue(any(r["address"]=="0.0.0.0" and r["relation"]=="network contains IP" for r in hits("10.30.252.45")))
        facts=ip_search.candidate_facts(cfg)
        for raw in ("10","10.30","10.30.252","10.30.252.",".10.30.252","10.31.252","10.30.252.0/24","10.30.252.45"):
            q=ip_search.parse_query(raw,"auto")
            self.assertEqual(ip_search.candidate_may_match(q,facts),bool(hits(raw)),raw)

    def test_only_broad_routes_are_negative_in_partial_index(self):
        broad="ip route 0.0.0.0 0.0.0.0 192.0.2.1\nip prefix-list BOGON permit 10.0.0.0/8\nip route 10.30.0.0 255.255.0.0 192.0.2.1\n"
        for raw in ("10.30.252","10.30.252.",".10.30.252"):
            q=ip_search.parse_query(raw,"auto")
            self.assertFalse(list(ip_search.find_matches(broad,q)),raw)
            self.assertFalse(ip_search.candidate_may_match(q,ip_search.candidate_facts(broad)),raw)
