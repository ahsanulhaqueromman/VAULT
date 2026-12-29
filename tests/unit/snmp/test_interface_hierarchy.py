import unittest
from unittest.mock import Mock
from types import SimpleNamespace

from domain.snmp import mib
from domain.shared.errors import OperationFailed
from infrastructure.snmp.client import UdpSnmpClient, _OptionalTableSocket
from presentation.snmp.serializers import interface_json


def fixture_rows():
    names = {10:"Eth-Trunk100",11:"100GE0/1/49",12:"100GE0/1/50",20:"25GE0/1/41",
             21:"25GE0/1/41.1235",22:"25GE0/1/41.1246",23:"25GE0/1/41.1761",
             30:"Po20",31:"Po20.3500",32:"Po20.3501",40:"Vlan20",41:"25GE0/1/41.9999",
             42:"guest-vlan",43:"Vlanif20",50:"Eth-Trunk101"}
    types = {10:161,11:6,12:6,20:6,21:6,22:6,23:6,30:161,31:53,32:53,40:136,
             41:6,42:135,43:136,50:161}
    return mib.parse_interfaces({"name":{str(i):n for i,n in names.items()},
                                 "type":{str(i):t for i,t in types.items()},
                                 "oper":{str(i):1 for i in names},
                                 "admin":{str(i):1 for i in names}})


class InterfaceHierarchyTests(unittest.TestCase):
    def test_observed_stack_only_and_direction(self):
        rows=mib.attach_interface_hierarchy(fixture_rows(), {
            "10.11":1,"10.12":1,"21.20":1,"22.20":1,"23.20":1,
            "31.30":1,"32.30":1,"40.20":1,"42.20":1,"43.20":1,
            "0.10":1,"10.0":1,"41.20":2,"9999.20":1,"20.20":1})
        by={r.index:r for r in rows}
        self.assertEqual({i:(r.parent_index,r.parent_relation) for i,r in by.items() if r.parent_index is not None},
                         {11:(10,"member"),12:(10,"member"),21:(20,"subinterface"),22:(20,"subinterface"),
                          23:(20,"subinterface"),31:(30,"subinterface"),32:(30,"subinterface"),42:(20,"subinterface")})
        self.assertIsNone(by[41].parent_index)  # name suffix alone and inactive edge not enough
        self.assertIsNone(by[40].parent_index)  # SVI is not a physical-port child
        self.assertEqual(interface_json(by[11])["parent_source"],"IF-MIB ifStackStatus")
        self.assertIsNone(interface_json(by[11])["link_status"])
        self.assertIsNone(interface_json(by[11])["protocol_status"])

    def test_ambiguous_and_unavailable_never_fabricate(self):
        src=fixture_rows()
        for stack in (None,{},{"10.11":1,"50.11":1,"21.20":1,"21.30":1},
                      {"10.11":1,"broken":1}, {"10.11":mib.NO_SUCH}):
            by={r.index:r for r in mib.attach_interface_hierarchy(src,stack)}
            self.assertIsNone(by[11].parent_index)
            self.assertIsNone(by[21].parent_index)

    def test_live_walk_only_one_bounded_read_and_fallback(self):
        for result in ({"10.11":1}, OperationFailed("timeout"), {}):
            c=UdpSnmpClient()
            sock=Mock()
            c._resolve_pinned=Mock(return_value="192.0.2.1")
            c._open_socket=Mock(return_value=(sock,("192.0.2.1",161)))
            c._get=Mock(return_value={})
            tables={
                mib.OID_IF_NAME:{"10":b"Eth-Trunk100","11":b"100GE0/1/49"},
                mib.OID_IF_TYPE:{"10":161,"11":6},
                mib.OID_IF_OPER_STATUS:{"10":1,"11":1}}
            c._safe_walk=Mock(side_effect=lambda *a:tables.get(a[-1],{}))
            c._safe_walk_columns=Mock(side_effect=lambda *a: {oid:tables.get(oid,{}) for oid in a[-2]})
            c._poll_optical_power=Mock(return_value={})
            c._walk=Mock(side_effect=result if isinstance(result,Exception) else None,
                         return_value=result)
            rows,_=c.poll_live(SimpleNamespace(ip="192.0.2.1",port=161,timeout_s=1))
            self.assertEqual(c._walk.call_count,1)
            self.assertEqual(c._walk.call_args.args[-1],mib.OID_IF_STACK_STATUS)
            self.assertTrue(c._walk.call_args.kwargs["strict"])
            self.assertFalse(c._walk.call_args.kwargs["allow_getnext_fallback"])
            self.assertLessEqual(c._walk.call_args.args[0].remaining,64)
            self.assertLessEqual(c._walk.call_args.kwargs["max_rows"],5000)
            self.assertEqual(rows[1].parent_index,10 if result=={"10.11":1} else None)
            self.assertEqual(len(rows),2)
            sock.close.assert_called_once()

    def test_walk_repetition_limit_and_physical_only_skips_stack(self):
        c=UdpSnmpClient()
        root=mib.OID_IF_STACK_STATUS
        c._pdu_request=Mock(return_value=SimpleNamespace(
            varbinds=[(root+".10.11",1),(root+".10.12",1)],error_status=0))
        with self.assertRaises(OperationFailed):
            c._walk(None,None,"192.0.2.1",None,root,max_rows=2,strict=True)
        self.assertEqual(c._pdu_request.call_count,1)
        self.assertEqual(c._pdu_request.call_args.kwargs["field2"],20)
        c._resolve_pinned=Mock(return_value="192.0.2.1")
        c._open_socket=Mock(return_value=(Mock(),("192.0.2.1",161)))
        c._get=Mock(return_value={})
        tables={mib.OID_IF_NAME:{"11":b"Eth1"},mib.OID_IF_TYPE:{"11":6},mib.OID_IF_OPER_STATUS:{"11":1}}
        c._safe_walk=Mock(side_effect=lambda *a:tables.get(a[-1],{}))
        c._safe_walk_columns=Mock(side_effect=lambda *a: {oid:tables.get(oid,{}) for oid in a[-2]})
        c._poll_optical_power=Mock(return_value={})
        c._walk=Mock()
        rows,_=c.poll_live(SimpleNamespace(ip="192.0.2.1",port=161,timeout_s=1))
        self.assertEqual(len(rows),1)
        c._walk.assert_not_called()


    def test_optional_socket_counts_actual_wire_attempts_and_no_getnext_fallback(self):
        sock=Mock()
        wrapped=_OptionalTableSocket(sock,limit=2)
        wrapped.sendto(b"one",("192.0.2.1",161))
        wrapped.sendto(b"two",("192.0.2.1",161))
        with self.assertRaises(OperationFailed):
            wrapped.sendto(b"three",("192.0.2.1",161))
        self.assertEqual(sock.sendto.call_count,2)
        c=UdpSnmpClient()
        c._pdu_request=Mock(return_value=SimpleNamespace(varbinds=[],error_status=5))
        with self.assertRaises(OperationFailed):
            c._walk(wrapped,None,"192.0.2.1",None,mib.OID_IF_STACK_STATUS,strict=True,allow_getnext_fallback=False)
        self.assertEqual(c._pdu_request.call_count,1)

    def test_ieee_attached_only_for_unmapped_aggregates(self):
        from domain.snmp.live_pages import query_interfaces
        stack = {"10.11":1, "10.12":1, "50.12":1, "31.30":1}
        rows = mib.attach_interface_hierarchy(fixture_rows(), stack)
        # Existing member 11, conflicting 12, logical 31; fallback may only
        # establish an otherwise unobserved aggregate relationship.
        self.assertEqual(mib.memberless_aggregate_indices(rows), {30, 50})
        out = mib.attach_ieee_lag_members(rows, stack, {"11":50,"12":50,"20":50,"21":50,"31":50,"41":0,"9999":50})
        by = {r.index:r for r in out}
        self.assertEqual(by[11].parent_index,10)
        self.assertIsNone(by[12].parent_index)
        self.assertEqual(by[20].parent_index,50)
        self.assertEqual(by[20].parent_source,"IEEE8023-LAG-MIB dot3adAggPortAttachedAggID")
        self.assertIsNone(by[21].parent_index)
        self.assertEqual(by[31].parent_index,30)
        self.assertIsNone(by[41].parent_index)
        self.assertIsNone(next(r.parent_index for r in mib.attach_ieee_lag_members(rows, stack, {"20":50,"bad":50}) if r.index==20))
        # Cache paging must honor fallback's explicitly identified source.
        result=query_interfaces(out, page=1, size=100)
        self.assertEqual(next(r.index for r in out if r.parent_index==50),20)
        self.assertEqual(next(r["depth"] for r in result["rows"] if r["row"].index==20),1)

    def test_huawei_fallback_reuses_shared_budget_and_skips_other_vendor(self):
        from domain.snmp.entities import SnmpTarget
        for vendor, stack, fallback, expected_calls, parent in [
            ("1.3.6.1.4.1.2011.2.23", {}, {"11":10}, 2, 10),
            ("1.3.6.1.4.1.2011.2.23", {"10.11":1}, {}, 1, 10),
            ("1.3.6.1.4.1.2011.2.23", {}, OperationFailed("timeout"), 2, None),
            ("1.3.6.1.4.1.2011.2.23", OperationFailed("timeout"), {}, 1, None),
            ("1.3.6.1.4.1.9.1.1", {}, {"11":10}, 1, None),
        ]:
            with self.subTest(vendor=vendor,stack=stack,fallback=fallback):
                client=UdpSnmpClient()
                sock=Mock()
                client._resolve_pinned=Mock(return_value="192.0.2.1")
                client._open_socket=Mock(return_value=(sock,("192.0.2.1",161)))
                client._get=Mock(return_value={mib.OID_SYS_OBJECT_ID:vendor})
                tables={mib.OID_IF_NAME:{"10":b"Eth-Trunk100","11":b"100GE0/1/49"},mib.OID_IF_TYPE:{"10":161,"11":6},mib.OID_IF_OPER_STATUS:{"10":1,"11":1}}
                client._safe_walk=Mock(side_effect=lambda *a:tables.get(a[-1],{}))
                client._safe_walk_columns=Mock(side_effect=lambda *a: {oid:tables.get(oid,{}) for oid in a[-2]})
                client._poll_optical_power=Mock(return_value={})
                def walk(wrapped, addr, ip, target, oid, **kw):
                    wrapped.sendto(b"fixture",addr)
                    result=stack if oid==mib.OID_IF_STACK_STATUS else fallback
                    if isinstance(result,Exception): raise result
                    return result
                client._walk=Mock(side_effect=walk)
                rows,_=client.poll_live(SnmpTarget("192.0.2.1",161,retries=2,timeout_s=1))
                self.assertEqual(client._walk.call_count,expected_calls)
                self.assertEqual(rows[1].parent_index,parent)
                if expected_calls==2:
                    first,second=client._walk.call_args_list
                    self.assertIs(first.args[0],second.args[0])
                    self.assertEqual(second.args[3].retries,0)
                    self.assertEqual(second.args[4],mib.OID_LAG_ATTACHED_AGG_ID)
                    self.assertTrue(second.kwargs["strict"])
                    self.assertFalse(second.kwargs["allow_getnext_fallback"])
                    self.assertLessEqual(sock.sendto.call_count,64)

    def test_fallback_cannot_exceed_original_datagram_limit(self):
        from domain.snmp.entities import SnmpTarget
        c=UdpSnmpClient(); sock=Mock()
        c._resolve_pinned=Mock(return_value="192.0.2.1")
        c._open_socket=Mock(return_value=(sock,("192.0.2.1",161)))
        c._get=Mock(return_value={mib.OID_SYS_OBJECT_ID:"1.3.6.1.4.1.2011.2.23"})
        tables={mib.OID_IF_NAME:{"10":b"Eth-Trunk100","11":b"100GE0/1/49"},mib.OID_IF_TYPE:{"10":161,"11":6},mib.OID_IF_OPER_STATUS:{"10":1,"11":1}}
        c._safe_walk=Mock(side_effect=lambda *a:tables.get(a[-1],{}))
        c._safe_walk_columns=Mock(side_effect=lambda *a: {oid:tables.get(oid,{}) for oid in a[-2]})
        c._poll_optical_power=Mock(return_value={})
        def walk(wrapped, addr, ip, target, oid, **kw):
            if oid==mib.OID_IF_STACK_STATUS:
                # Consume all except one packet, then succeed empty.
                for _ in range(wrapped.remaining-1): wrapped.sendto(b"fixture",addr)
                return {}
            self.assertFalse(wrapped.allow_v3_resync)
            self.assertEqual(target.retries,0)
            wrapped.sendto(b"fixture",addr)
            wrapped.sendto(b"fixture",addr)  # must be rejected before send
            self.fail("fallback exceeded shared network budget")
        c._walk=Mock(side_effect=walk)
        rows,_=c.poll_live(SnmpTarget("192.0.2.1",161,retries=2,timeout_s=1))
        self.assertEqual(sock.sendto.call_count,8)
        self.assertIsNone(rows[1].parent_index)
        self.assertEqual(c._walk.call_count,2)
