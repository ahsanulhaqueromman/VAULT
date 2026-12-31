"""Exercise GETBULK walks, parsers and interface assembly without sending traffic."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from domain.shared.errors import OperationFailed
from domain.snmp import codec, ip_inventory as ips, mib
from domain.snmp.entities import SnmpTarget
from infrastructure.snmp.client import UdpSnmpClient, _OptionalTableSocket
from presentation.snmp.serializers import interface_json


class LiveTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.client = UdpSnmpClient()
        self.target = SnmpTarget("192.0.2.8", 161)
        self.client._resolve_pinned = lambda host: host
        self.socket = Mock()
        self.client._open_socket = lambda *args: (self.socket, None)
        self.client._pdu_request = self.reply
        self.enterprise = 9
        self.tables = {
            mib.OID_IF_NAME: {"11": b"Eth11"},
            mib.OID_IF_TYPE: {"11": 6},
            mib.OID_IF_OPER_STATUS: {"11": 1},
            mib.OID_IF_ADMIN_STATUS: {"11": 1},
            mib.OID_IF_IN_ERRORS: {"11": 0},
            mib.OID_IF_OUT_ERRORS: {"11": 4294967295},
            mib.OID_IF_IN_DISCARDS: {"11": 14},
            mib.OID_IF_OUT_DISCARDS: {"11": 99},
            mib.OID_LLDP_LOC_PORT_ID: {"3": b"Eth11"},
            mib.OID_LLDP_REM_SYS_NAME: {"1.3.5": b"edge"},
            mib.OID_LLDP_REM_PORT_ID: {"1.3.5": b"Eth2"},
            mib.OID_LLDP_REM_MAN_ADDR_IF: {"1.3.5.1.4.192.0.2.9": 4},
            mib.OID_CDP_CACHE_DEVICE_ID: {"11.4": b"router"},
            mib.OID_CDP_CACHE_DEVICE_PORT: {"11.4": b"Gi0/1"},
            mib.OID_CDP_CACHE_ADDR: {"11.4": bytes([192, 0, 2, 12])},
            mib.OID_BRIDGE_PORT_IFINDEX: {"9": 11},
            mib.OID_Q_PVID: {"9": 10},
            mib.OID_Q_VLAN_EGRESS: {"0.10": b"\x00\x80", "0.20": b"\x00\x80"},
            mib.OID_Q_VLAN_UNTAGGED: {"0.10": b"\x00\x80", "0.20": b"\x00\x00"},
        }
        self.requested = []

    def reply(self, sock, addr, ip, target, tag, oids, **kwargs):
        if tag == codec.TAG_GET_REQUEST:
            values = [(mib.OID_SYS_OBJECT_ID, f"1.3.6.1.4.1.{self.enterprise}.1")]
        else:
            self.assertEqual(tag, codec.TAG_GETBULK_REQUEST)
            # Real GETBULK results are repetition-major, with one lexicographic
            # successor per requested cursor. Mechanical fixture uses endOfMib
            # once a column is exhausted.
            self.requested.extend(oids)
            repetitions = kwargs.get("field2", 20)
            per_column = []
            for cursor in oids:
                root = next((r for r in self.tables if cursor == r or cursor.startswith(r+".")), cursor)
                table = self.tables.get(root, {})
                if isinstance(table, Exception):
                    raise table
                candidates = [(root+"."+suffix, value) for suffix, value in table.items()]
                candidates.sort(key=lambda pair: tuple(map(int,pair[0].split("."))))
                current = tuple(map(int,cursor.split(".")))
                rows = [pair for pair in candidates if tuple(map(int,pair[0].split("."))) > current]
                rows = rows[:repetitions]
                if len(rows) < repetitions:
                    rows += [(cursor, codec.END_OF_MIB)] * (repetitions-len(rows))
                per_column.append(rows)
            values = [row[i] for i in range(repetitions) for row in per_column]
        return SimpleNamespace(error_status=0, varbinds=values)

    def test_large_address_table_keeps_uptime_check_within_packet_budget(self):
        ports = mib.parse_interfaces({"type":{"11":6}, "name":{"11":"Eth11"}})
        total = 500
        cursor = 0

        def batch(sock, addr, ip, target, tag, oids, **kwargs):
            nonlocal cursor
            sock.sendto(b"test", None)
            if tag == codec.TAG_GET_REQUEST:
                return SimpleNamespace(error_status=0, varbinds=[(mib.OID_SYS_UPTIME, 5001)])
            rows = []
            for _ in range(kwargs["field2"]):
                for oid in oids:
                    if cursor >= total:
                        rows.append((oid, codec.END_OF_MIB))
                    else:
                        root = ".".join(oid.split(".")[:10])
                        suffix = f"1.4.10.0.{cursor // 250}.{cursor % 250 + 1}"
                        rows.append((root + "." + suffix, 11 if root == ips.IP_INDEX else 1))
                cursor += 1
            return SimpleNamespace(error_status=0, varbinds=rows)

        self.client._pdu_request = batch
        result = self.client._poll_addresses(self.socket, None, self.target.ip, self.target, ports, 5000)
        self.assertEqual(len(result.rows), total)
        self.assertLess(self.socket.sendto.call_count, 96)

    def test_small_agent_retries_too_big_once(self):
        self.client._pdu_request = Mock(side_effect=[
            SimpleNamespace(error_status=1, varbinds=[]),
            SimpleNamespace(error_status=0, varbinds=[(ips.IP_INDEX, codec.END_OF_MIB)]),
        ])
        result = self.client._walk_columns(self.socket, None, self.target.ip, self.target,
                                           (ips.IP_INDEX,), repetitions=8, fallback_repetitions=5)
        self.assertEqual(result, {ips.IP_INDEX: {}})
        self.assertEqual([call.kwargs["field2"] for call in self.client._pdu_request.call_args_list], [8, 5])

    def test_ip_inventory_uses_exact_indexes_and_does_not_copy_to_lacp_members(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        for index, name, kind in (("12", b"Eth12", 6), ("20", b"Port-channel1", 161),
                                  ("21", b"Port-channel1.100", 135), ("30", b"Vlan30", 136)):
            self.tables[mib.OID_IF_NAME][index] = name
            self.tables[mib.OID_IF_TYPE][index] = kind
            self.tables[mib.OID_IF_OPER_STATUS][index] = 1
            self.tables[mib.OID_IF_ADMIN_STATUS][index] = 1
        self.tables[mib.OID_IF_STACK_STATUS] = {"20.11":1, "20.12":1, "21.20":1}
        self.tables[mib.OID_LAG_ATTACHED_AGG_ID] = {"11":20, "12":20}
        self.tables[ips.ACTOR] = {"11":b"\xbc", "12":b"\xbc"}
        self.tables[ips.PARTNER] = {"11":b"\x3c", "12":b"\x3d"}
        ipv6 = "2.16.32.1.13.184." + "0."*11 + "1"
        indexes = {"1.4.10.0.0.1":20, "1.4.10.0.0.2":21, "1.4.10.0.0.3":30, ipv6:11}
        self.tables[ips.IP_INDEX] = indexes
        self.tables[ips.IP_PREFIX] = {
            "1.4.10.0.0.1":ips.PREFIX_ORIGIN+"20.1.4.10.0.0.0.30",
            "1.4.10.0.0.2":ips.PREFIX_ORIGIN+"20.1.4.10.0.0.0.30",  # wrong ifIndex
            "1.4.10.0.0.3":ips.PREFIX_ORIGIN+"30.1.4.10.0.1.0.24",  # wrong network
            ipv6:ips.PREFIX_ORIGIN+"11.2.16.32.1.13.184."+"0."*12+"64",
        }
        for oid in (ips.IP_STATUS, ips.IP_ROW, ips.IP_TYPE):
            self.tables[oid] = dict.fromkeys(indexes, 1)
        inventory = self.client.poll_inventory(self.target).ip_inventory
        self.assertEqual(inventory.source, "ipAddressTable")
        found = {r["address"]:r for r in inventory.rows}
        self.assertEqual(len(found), 4)
        self.assertEqual(found["10.0.0.1"]["prefix_length"], 30)
        self.assertIsNone(found["10.0.0.2"]["prefix_length"])
        self.assertIsNone(found["10.0.0.3"]["prefix_length"])
        self.assertEqual(found["2001:db8::1"]["prefix_length"], 64)
        self.assertEqual(found["2001:db8::1"]["interface"], "Eth11")
        self.assertEqual(found["10.0.0.3"]["interface"], "Vlan30")
        self.assertEqual(found["10.0.0.3"]["members"], [])
        self.assertEqual(found["10.0.0.1"]["interface"], "Port-channel1")
        self.assertEqual(found["10.0.0.2"]["aggregate"], "Port-channel1")
        self.assertEqual([p["lacp"] for p in found["10.0.0.2"]["members"]], ["forwarding","unconfirmed"])

    def test_ip_inventory_rejects_partial_unusable_and_malformed_assignments(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        indexes = {"1.4.10.0.0.1":999, "1.4.10.0.0.2":11, "1.4.10.0.0.3":11,
                   "1.4.10.0.0.4":11, "1.4.10.0.0.5":11, "1.4.224.0.0.5":11,
                   "1.4.169.254.1.1":11, "1.4.10.1.999.1":11, "1.4.10.1.1":11}
        self.tables[ips.IP_INDEX] = indexes
        for oid in (ips.IP_STATUS, ips.IP_ROW, ips.IP_TYPE):
            self.tables[oid] = dict.fromkeys(indexes, 1)
        self.tables[ips.IP_STATUS]["1.4.10.0.0.2"] = 6
        self.tables[ips.IP_TYPE]["1.4.10.0.0.3"] = 2
        self.tables[ips.IP_ROW]["1.4.10.0.0.4"] = 2
        del self.tables[ips.IP_STATUS]["1.4.10.0.0.5"]
        self.tables[ips.V4_INDEX] = {"10.0.0.3":11}
        self.tables[ips.V4_ADDR] = {"10.0.0.3":"10.0.0.3"}
        evidence=self.client.poll_inventory(self.target).ip_inventory
        self.assertEqual([(r["address"],r["address_status"]) for r in evidence.rows],[("10.0.0.2","tentative")])
        self.tables[ips.IP_STATUS]["1.4.10.0.0.2"]=7
        self.assertEqual(self.client.poll_inventory(self.target).ip_inventory.rows[0]["address_status"],"duplicate")
        self.assertNotIn(ips.V4_INDEX, self.requested)
        self.tables[ips.IP_STATUS] = OperationFailed("timeout")
        snap = self.client.poll_inventory(self.target)
        self.assertIsNone(snap.ip_inventory)
        self.assertTrue(snap.interfaces)

    def test_split_family_agent_keeps_legacy_ipv4_and_modern_duplicate_ipv6(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        key = "2.16.32.1.13.184." + "0."*11 + "9"
        for oid, value in ((ips.IP_INDEX, 11), (ips.IP_TYPE, 1), (ips.IP_STATUS, 7)):
            self.tables[oid] = {key: value}
        self.tables[ips.V4_INDEX] = {"10.0.0.4":11}
        self.tables[ips.V4_ADDR] = {"10.0.0.4":"10.0.0.4"}
        rows = self.client.poll_inventory(self.target).ip_inventory.rows
        self.assertEqual({(r["address"], r["source"], r["address_status"]) for r in rows}, {
            ("2001:db8::9", "ipAddressTable", "duplicate"), ("10.0.0.4", "ipAddrTable", "unknown")})
        ports = mib.parse_interfaces({"type":{"11":6}, "name":{"11":"Eth11"}})
        args = (self.socket, None, self.target.ip, self.target, ports, 5000)
        self.client._get.side_effect = [{mib.OID_SYS_UPTIME: 5001}, {}]
        self.assertEqual([r["address_status"] for r in self.client._poll_addresses(*args).rows], ["duplicate"])
        self.client._get.side_effect = [{mib.OID_SYS_UPTIME: 5001}, {mib.OID_SYS_UPTIME: 3}]
        self.assertIsNone(self.client._poll_addresses(*args))
        self.client._get.side_effect = None
        self.tables[ips.V4_INDEX] = OperationFailed("timeout")
        rows = self.client.poll_inventory(self.target).ip_inventory.rows
        self.assertEqual([r["address_status"] for r in rows], ["duplicate"])

    def test_link_local_modern_evidence_does_not_hide_legacy_global_ipv6(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        local = "2.16.254.128." + "0."*13 + "1"
        for oid, value in ((ips.IP_INDEX, 11), (ips.IP_TYPE, 1), (ips.IP_STATUS, 7)):
            self.tables[oid] = {local: value}
        key = "42.32.1.13.184." + "0."*11 + "9"
        self.tables[ips.V6_LOWER] = {"42":ips.IF_INDEX+"11"}
        self.tables[ips.V6_ANYCAST] = {key:2}
        self.tables[ips.V6_STATUS] = {key:1}
        rows = self.client.poll_inventory(self.target).ip_inventory.rows
        self.assertEqual({r["address"]: r["address_status"] for r in rows},
                         {"fe80::1": "duplicate", "2001:db8::9": "unknown"})

    def test_legacy_ipv6_requires_verified_ifindex_and_coexists_with_ipv4(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        key = "42.32.1.13.184." + "0."*11 + "9"
        self.tables[ips.V4_INDEX] = {"10.0.0.4":11}
        self.tables[ips.V4_ADDR] = {"10.0.0.4":"10.0.0.4"}
        self.tables[ips.V6_LOWER] = {"42":ips.IF_INDEX+"11"}
        self.tables[ips.V6_PREFIX] = {key:64}
        self.tables[ips.V6_ANYCAST] = {key:2}
        self.tables[ips.V6_STATUS] = {key:1}
        rows = self.client.poll_inventory(self.target).ip_inventory.rows
        self.assertEqual([(r["address"], r["source"]) for r in rows],
                         [("10.0.0.4","ipAddrTable"), ("2001:db8::9","ipv6AddrTable")])
        self.assertEqual((rows[1]["prefix_length"], rows[1]["interface"]), (64, "Eth11"))
        self.tables[ips.V6_LOWER] = {"42":"0.0"}
        self.assertEqual(len(self.client.poll_inventory(self.target).ip_inventory.rows), 1)
        self.tables[ips.V6_LOWER] = OperationFailed("unsupported")
        self.assertEqual(len(self.client.poll_inventory(self.target).ip_inventory.rows), 1)

    def test_modern_partial_preserves_valid_rows_without_legacy_override(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        keys = [f"1.4.10.0.0.{i}" for i in range(1, 5)]
        self.tables[ips.IP_INDEX] = dict.fromkeys(keys, 11)
        self.tables[ips.IP_TYPE] = dict(zip(keys, (1, 1, 2, 1)))
        self.tables[ips.IP_STATUS] = dict(zip(keys, (1, 3, 1)))
        self.tables[ips.V4_INDEX] = {"10.0.0.4":11}
        self.tables[ips.V4_ADDR] = {"10.0.0.4":"10.0.0.4"}
        snapshot = self.client.poll_inventory(self.target)
        self.assertEqual(snapshot.ip_coverage, {"ipv4":"partial", "ipv6":"empty"})
        self.assertEqual([(r["address"], r["address_status"]) for r in snapshot.ip_inventory.rows],
                         [("10.0.0.1","preferred"), ("10.0.0.2","invalid")])
        self.assertNotIn(ips.V4_INDEX, self.requested)

    def test_ipv4_timeout_does_not_hide_verified_legacy_ipv6(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        key = "42.32.1.13.184." + "0."*11 + "9"
        self.tables[ips.V4_INDEX] = OperationFailed("SNMP timeout")
        self.tables[ips.V6_LOWER] = {"42":ips.IF_INDEX+"11"}
        self.tables[ips.V6_ANYCAST] = {key:2}
        self.tables[ips.V6_STATUS] = {key:1}
        snapshot = self.client.poll_inventory(self.target)
        self.assertEqual(snapshot.ip_coverage, {"ipv4":"timeout", "ipv6":"full"})
        self.assertEqual([(r["address"],r["source"]) for r in snapshot.ip_inventory.rows],
                         [("2001:db8::9","ipv6AddrTable")])

    def test_address_walk_distinguishes_no_object_empty_and_timeout(self):
        ports = mib.parse_interfaces({"type":{"11":6}, "name":{"11":"Eth11"}})
        args = (self.socket, None, self.target.ip, self.target, ports, 5000)
        for status, error in (("timeout", TimeoutError()), ("partial", OperationFailed("incomplete"))):
            self.client._pdu_request = Mock(side_effect=error)
            coverage = {}
            self.assertIsNone(self.client._poll_addresses(*args, coverage))
            self.assertEqual(coverage, {"ipv4":status,"ipv6":status})
            self.assertEqual(self.client._pdu_request.call_count, 1)
        for expected, missing in (("unsupported",True), ("empty",False)):
            def absent(sock, addr, ip, target, tag, oids, **kwargs):
                return SimpleNamespace(error_status=0, varbinds=[(oid,codec.NO_SUCH) for oid in oids],
                                       no_such_objects=set(range(len(oids))) if missing else set())
            self.client._pdu_request = absent
            coverage = {}
            self.assertIsNone(self.client._poll_addresses(*args, coverage))
            self.assertEqual(coverage, {"ipv4":expected, "ipv6":expected})

    def test_link_local_ipv6_keeps_separate_port_scopes(self):
        ports = mib.parse_interfaces({"type":{"11":6, "12":6}, "name":{"11":"Eth11","12":"Eth12"}})
        key = "4.20.254.128." + "0."*13 + "1.0.0.0."
        indexes = {key+"11":11, key+"12":12}
        tables = {ips.IP_INDEX:indexes, ips.IP_TYPE:dict.fromkeys(indexes,1), ips.IP_STATUS:dict.fromkeys(indexes,1)}
        self.assertEqual(ips.assignments(ports, tables), {("fe80::1",11):None, ("fe80::1",12):None})

    def test_legacy_address_check_and_restart(self):
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 5000})
        self.tables[ips.V4_INDEX] = {"10.0.0.4":11, "10.0.0.5":11}
        self.tables[ips.V4_ADDR] = {"10.0.0.4":"10.0.0.4", "10.0.0.5":"10.0.0.6"}
        snap = self.client.poll_inventory(self.target)
        self.assertEqual(snap.ip_inventory.source, "ipAddrTable")
        self.assertIsNone(snap.ip_inventory.rows[0]["prefix_length"])
        self.tables[ips.V4_MASK] = {"10.0.0.4":"255.255.255.252"}
        self.assertEqual(self.client.poll_inventory(self.target).ip_inventory.rows[0]["prefix_length"], 30)
        self.tables[ips.V4_MASK] = {"10.0.0.4":"255.0.255.0"}
        self.assertIsNone(self.client.poll_inventory(self.target).ip_inventory.rows[0]["prefix_length"])
        self.assertEqual([r["address"] for r in snap.ip_inventory.rows], ["10.0.0.4"])
        self.client._get = Mock(return_value={mib.OID_SYS_UPTIME: 10})
        self.assertIsNone(self.client._poll_addresses(self.socket, None, self.target.ip, self.target,
                                                      snap.interfaces, 5000))

    def test_ambiguous_lag_and_stack_only_never_invent_lacp(self):
        ports = mib.parse_interfaces({"type":{"1":6,"2":161,"3":161},
                                      "name":{"1":"Eth1","2":"Po1","3":"Po2"}})
        def sample(stack, lag):
            return ips.inventory(ports, {("10.1.1.1",2):None}, self.target.ip, "", "ipAddressTable",
                                 stack, lag).rows[0]["members"]
        self.assertEqual(sample({"2.1":1}, {})[0]["lacp"], "unknown")
        self.assertEqual(sample({"2.1":1, "3.1":1}, {mib.OID_LAG_ATTACHED_AGG_ID:{"1":2}}), [])
        self.assertEqual(sample({"2.1":1}, {mib.OID_LAG_ATTACHED_AGG_ID:{"1":0}}), [])

    def test_live_for_all_families_and_standard_fallback(self):
        for pen in (9, 2011, 2636, 14988, 12356, 3320, 37950, 6027, 25506, 30065, 11863, 99999):
            with self.subTest(pen=pen):
                self.enterprise = pen
                rows, neighbors = self.client.poll_live(self.target)
                row = interface_json(rows[0])
                self.assertEqual((row["in_errors"], row["out_errors"]), (None, None))
                self.assertEqual((row["in_discards"], row["out_discards"]), (None, None))
                self.assertEqual((row["pvid"], row["tagged_vlans"], row["untagged_vlans"]), (None, None, None))
                self.assertEqual(row["name"], "Eth11")
                self.assertEqual(row["oper_status"], "up")
                self.assertEqual(neighbors, [])
                self.assert_unused_roots_not_polled()

    def assert_unused_roots_not_polled(self):
        omitted = (mib.OID_IF_IN_ERRORS, mib.OID_IF_OUT_ERRORS,
                   mib.OID_IF_IN_DISCARDS, mib.OID_IF_OUT_DISCARDS,
                   mib.OID_BRIDGE_PORT_IFINDEX, mib.OID_Q_PVID,
                   mib.OID_Q_VLAN_EGRESS, mib.OID_Q_VLAN_UNTAGGED,
                   mib.OID_LLDP_LOC_PORT_ID, mib.OID_LLDP_REM_SYS_NAME,
                   mib.OID_LLDP_REM_PORT_ID, mib.OID_LLDP_REM_MAN_ADDR_IF,
                   mib.OID_CDP_CACHE_DEVICE_ID, mib.OID_CDP_CACHE_DEVICE_PORT,
                   mib.OID_CDP_CACHE_ADDR)
        for root in omitted:
            self.assertFalse(any(oid == root or oid.startswith(root + ".")
                                 for oid in self.requested), root)

    def test_multi_column_core_walk_reduces_wire_requests_without_losing_rows(self):
        roots = [mib.OID_IF_TYPE, mib.OID_IF_ADMIN_STATUS, mib.OID_IF_OPER_STATUS]
        for root in roots:
            self.tables[root] = {str(idx): (idx % 3) + 1 for idx in range(1, 65)}
        calls = []
        reply = self.client._pdu_request
        def counted(*args, **kwargs):
            calls.append(tuple(args[5]))
            return reply(*args, **kwargs)
        self.client._pdu_request = counted
        expected = {root:self.client._safe_walk(self.socket,None,self.target.ip,self.target,root) for root in roots}
        single = len(calls)
        calls.clear()
        actual = self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots,12)
        self.assertEqual(actual,expected)
        self.assertEqual(len(actual[roots[0]]),64)
        self.assertLess(len(calls),single)
        self.assertTrue(all(len(oids)==3 for oids in calls))

    def test_64_physical_ports_and_logical_rows_keep_exact_counts(self):
        from domain.snmp.live_pages import physical_counts
        keys = [str(i) for i in range(1, 139)]
        self.tables[mib.OID_IF_NAME] = {
            k: (f"Gi0/{k}" if int(k) <= 64 else f"Vlan{k}").encode() for k in keys}
        self.tables[mib.OID_IF_DESCR] = self.tables[mib.OID_IF_NAME].copy()
        self.tables[mib.OID_IF_ALIAS] = {k: b"fixture" for k in keys}
        self.tables[mib.OID_IF_TYPE] = {k: 6 if int(k) <= 64 else 136 for k in keys}
        self.tables[mib.OID_IF_ADMIN_STATUS] = {k: 1 if int(k) <= 19 else 2 for k in keys}
        self.tables[mib.OID_IF_OPER_STATUS] = {k: 1 if int(k) <= 11 else 2 for k in keys}
        self.tables[mib.OID_IF_MTU] = {k: 1500 for k in keys}
        self.tables[mib.OID_IF_SPEED] = {k: 1000000000 for k in keys}
        self.tables[mib.OID_IF_HIGH_SPEED] = {k: 1000 for k in keys}
        self.tables[mib.OID_IF_PHYS_ADDR] = {k: bytes.fromhex("001122334455") for k in keys}
        for root in (mib.OID_IF_IN_ERRORS, mib.OID_IF_OUT_ERRORS,
                     mib.OID_IF_IN_DISCARDS, mib.OID_IF_OUT_DISCARDS):
            self.tables[root] = {k: int(k) for k in keys}
        calls = []
        original_reply = self.client._pdu_request
        def counted(*args, **kwargs):
            calls.append(tuple(args[5]))
            return original_reply(*args, **kwargs)
        self.client._pdu_request = counted
        batched, neighbors = self.client.poll_live(self.target)
        batched_requests = len(calls)
        self.assertEqual(len(batched), 138)
        self.assertEqual(physical_counts(batched), (64, 11, 45))
        self.assertEqual(neighbors, [])
        self.assert_unused_roots_not_polled()
        self.assertTrue(any(len(oids) > 1 for oids in calls))
        calls.clear()
        self.client._safe_walk_columns = lambda sock, addr, ip, target, roots, repetitions=12: {
            root: self.client._safe_walk(sock, addr, ip, target, root) for root in roots}
        serial, _ = self.client.poll_live(self.target)
        self.assertEqual(serial, batched)
        self.assertLess(batched_requests, len(calls))

    def test_batch_error_falls_back_to_individual_columns(self):
        roots = [mib.OID_IF_TYPE, mib.OID_IF_OPER_STATUS, mib.OID_IF_NAME]
        original = self.client._pdu_request
        requests = []
        def reject_batch(*args, **kwargs):
            requests.append(tuple(args[5]))
            if len(args[5]) > 1:
                return SimpleNamespace(error_status=1, varbinds=[])
            return original(*args, **kwargs)
        self.client._pdu_request = reject_batch
        result = self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots)
        self.assertEqual(result,{root:self.tables[root] for root in roots})
        self.assertEqual(requests[0],tuple(roots))
        self.assertTrue(all(len(oids)==1 for oids in requests[1:]))
        requests.clear()
        self.assertEqual(self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots),result)
        self.assertTrue(all(len(oids)==1 for oids in requests))

    def test_partial_multi_column_response_retries_strict_individual_walks(self):
        roots = [mib.OID_IF_TYPE, mib.OID_IF_OPER_STATUS, mib.OID_IF_NAME]
        original = self.client._pdu_request
        def malformed(*args, **kwargs):
            if len(args[5]) > 1:
                return SimpleNamespace(error_status=0, varbinds=[(roots[0]+".11",6)])
            return original(*args, **kwargs)
        self.client._pdu_request = malformed
        self.assertEqual(self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots),
                         {root:self.tables[root] for root in roots})

    def test_optional_deadline_limits_wire_activity_even_within_one_walk(self):
        bounded = _OptionalTableSocket(self.socket, 100, deadline=0)
        with self.assertRaises(OperationFailed):
            bounded.sendto(b"fixture", None)
        with self.assertRaises(TimeoutError):
            bounded.recvfrom(1024)
        self.socket.sendto.assert_not_called()
        self.socket.recvfrom.assert_not_called()

    def test_unused_tables_do_not_delay_or_fail_live_inventory(self):
        for root in (mib.OID_IF_IN_ERRORS, mib.OID_IF_OUT_ERRORS,
                     mib.OID_IF_IN_DISCARDS, mib.OID_IF_OUT_DISCARDS,
                     mib.OID_BRIDGE_PORT_IFINDEX, mib.OID_Q_PVID,
                     mib.OID_Q_VLAN_EGRESS, mib.OID_Q_VLAN_UNTAGGED,
                     mib.OID_LLDP_REM_SYS_NAME, mib.OID_CDP_CACHE_DEVICE_ID):
            self.tables[root] = OperationFailed("unsupported table timeout")
        rows, neighbors = self.client.poll_live(self.target)
        row = rows[0]
        self.assertEqual((row.in_errors, row.out_errors, row.out_discards), (None, None, None))
        self.assertEqual((row.pvid, row.tagged_vlans, row.untagged_vlans), (None, None, None))
        self.assertEqual(neighbors, [])
        self.assertEqual(row.oper_status, "up")
        self.assert_unused_roots_not_polled()

    def test_partial_inventory_never_replaces_directory_or_live_snapshot(self):
        self.tables[mib.OID_IF_TYPE]["12"] = 6
        self.tables[mib.OID_IF_NAME]["12"] = b"Eth12"
        snapshot = self.client.poll_inventory(self.target)
        self.assertEqual((snapshot.port_count, snapshot.ports_up, snapshot.ports_other), (2, 1, 1))
        self.assertFalse(snapshot.interfaces)
        self.assertNotIn(mib.OID_LLDP_REM_SYS_NAME, self.requested)
        self.assertNotIn(mib.OID_IF_IN_ERRORS, self.requested)
        with self.assertRaisesRegex(OperationFailed, "Incomplete IF-MIB"):
            self.client.poll_live(self.target)
        self.assertEqual(self.socket.close.call_count, 2)
