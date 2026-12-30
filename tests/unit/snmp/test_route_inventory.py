import unittest
import ipaddress
from domain.snmp.route_inventory import MODERN, configured_routes, parse_routes


class RouteInventoryTests(unittest.TestCase):
    def test_current_ipv4_ipv6_routes_and_missing_columns(self):
        def key(prefix, hop):
            n = ipaddress.ip_network(prefix)
            h = ipaddress.ip_address(hop)
            parts = [
                1 if n.version == 4 else 2,
                len(n.network_address.packed),
                *n.network_address.packed,
                n.prefixlen,
                2,
                0,
                0,
                1 if h.version == 4 else 2,
                len(h.packed),
                *h.packed,
            ]
            return ".".join(map(str, parts))

        v4 = key("198.51.100.0/24", "192.0.2.1")
        v6 = key("2001:db8::/48", "2001:db8:1::1")
        tables = {MODERN[0]: {v4: 11, v6: 12}, MODERN[1]: {v4: 14, v6: 13}, MODERN[2]: {v4: 1, v6: 1}}
        rows = parse_routes(tables, MODERN, "blue", {11: ("Gi0/1", "Uplink")})
        self.assertEqual(
            [(r.prefix, r.protocol, r.context) for r in rows],
            [("198.51.100.0/24", "BGP", "blue"), ("2001:db8::/48", "OSPF", "blue")],
        )
        self.assertEqual(rows[0].description, "Uplink")
        del tables[MODERN[2]][v6]
        with self.assertRaises(ValueError):
            parse_routes(tables, MODERN)

    def test_route_names_are_never_next_hops(self):
        routes = list(
            configured_routes(
                "ip route 192.0.2.0 255.255.255.0 Null0 name customer 10.1.2.3\n"
                "ip route-static 198.51.100.0 24 GigabitEthernet0/1 10.1.2.4 description 10.1.2.5\n"
                "ip route 10.0.0.0 255.0.0.0 name no-gateway\n"
            )
        )
        self.assertEqual([r.next_hop for r in routes], ["", "10.1.2.4"])
        self.assertEqual(routes[1].interface, "GigabitEthernet0/1")

    def test_bgp_does_not_leak_into_another_process(self):
        config = (
            "router bgp 64512\n address-family ipv4 vrf blue\n  network 192.0.2.0 mask 255.255.255.0\n"
            " exit-address-family\n!\n router ospf 1\n  network 10.0.0.0 0.0.0.255 area 0\n"
        )
        self.assertEqual([(r.context, r.prefix) for r in configured_routes(config)], [("blue", "192.0.2.0/24")])

    def test_configured_prefixes_only(self):
        fixtures = [
            (
                "ip route vrf blue 192.0.2.0 255.255.255.0 198.51.100.1 name Branch\n"
                "ipv6 route 2001:db8::/48 2001:db8:1::1\nrouter bgp 64512\n address-family ipv4\n  network 203.0.113.0 mask 255.255.255.0\n"
                "interface Gi0/1\n ip address 10.0.0.1 255.255.255.0\n access-list 1 permit 10.0.0.0 0.0.0.255\n",
                {
                    ("192.0.2.0/24", "Static", "blue"),
                    ("2001:db8::/48", "Static", ""),
                    ("203.0.113.0/24", "BGP", ""),
                },
            ),
            (
                "ip route-static vpn-instance corp 192.0.2.0 24 198.51.100.1\n bgp 64512\n ipv6-family unicast\n  network 2001:db8:: 48\n",
                {("192.0.2.0/24", "Static", "corp"), ("2001:db8::/48", "BGP", "")},
            ),
            (
                "set routing-instances blue routing-options static route 192.0.2.0/24 next-hop 198.51.100.1\nset interfaces ge-0/0/0 unit 0 family inet address 10.1.1.1/24",
                {("192.0.2.0/24", "Static", "blue")},
            ),
            (
                "/ip route\nadd dst-address=192.0.2.0/24 gateway=198.51.100.1 comment=Branch\nadd dst-address=10.0.0.0/8 disabled=yes\n/ipv6 route\nadd dst-address=2001:db8::/48 gateway=2001:db8:1::1",
                {("192.0.2.0/24", "Static", ""), ("2001:db8::/48", "Static", "")},
            ),
            (
                "config router static\n edit 1\n set dst 192.0.2.0 255.255.255.0\n set gateway 198.51.100.1\n next\nend\nconfig router bgp\n config network6\n edit 1\n set prefix6 2001:db8::/48\n next\n end\nend",
                {("192.0.2.0/24", "Static", ""), ("2001:db8::/48", "BGP", "")},
            ),
        ]
        for text, expected in fixtures:
            with self.subTest(text=text):
                self.assertEqual({(r.prefix, r.protocol, r.context) for r in configured_routes(text)}, expected)
