import unittest
from domain.snmp import mib
from dataclasses import replace
from domain.snmp.live_pages import query_interfaces, status, protocol
from tests.unit.snmp.test_interface_hierarchy import fixture_rows

class LivePageTests(unittest.TestCase):
    def test_page_search_and_context_not_counted(self):
        rows=mib.attach_interface_hierarchy(fixture_rows(), {"10.11":1,"10.12":1,"21.20":1,"22.20":1,"23.20":1,"31.30":1,"32.30":1})
        res=query_interfaces(rows,page=1,size=10)
        self.assertEqual(res["total"],len(rows))
        self.assertEqual([x["row"].index for x in res["rows"]][:4],[10,11,12,20])
        second=query_interfaces(rows,page=2,size=10)
        ids=[x["row"].index for x in res["rows"]+second["rows"] if not x["context"]]
        self.assertEqual(len(ids),len(set(ids)))
        self.assertEqual(set(ids),{r.index for r in rows})
        child=query_interfaces(rows,query="3501")
        self.assertEqual(child["total"],1)
        self.assertEqual([(x["row"].index,x["depth"],x["context"]) for x in child["rows"]],[(30,0,True),(32,1,False)])
        aggregate=query_interfaces(rows,query="Eth-Trunk100")
        self.assertEqual(aggregate["total"],3)
        self.assertEqual([x["row"].index for x in aggregate["rows"]],[10,11,12])
        logical=query_interfaces(rows,filter_key="logical")
        self.assertEqual(logical["total"],sum(not r.is_physical for r in rows))
        self.assertTrue(any(x["context"] and x["row"].index==20 for x in logical["rows"]))
        with self.assertRaises(Exception):
            query_interfaces(rows,size=99999)

    def test_group_sort_and_standalone_rows(self):
        rows=mib.attach_interface_hierarchy(fixture_rows(), {"10.11":1,"10.12":1,"31.30":1,"32.30":1})
        result=query_interfaces(rows,page=1,size=50,sort="interface",direction="desc")
        ids=[x["row"].index for x in result["rows"]]
        self.assertEqual(ids[ids.index(10):ids.index(10)+3],[10,11,12])
        self.assertEqual(ids[ids.index(30):ids.index(30)+3],[30,31,32])
        for idx in (40,41,43,50):
            row=next(x for x in result["rows"] if x["row"].index==idx)
            self.assertEqual((row["depth"],row["context"]),(0,False))

    def test_status_uses_reported_admin_oper_and_retains_raw_protocol_contract(self):
        sample=fixture_rows()[1]
        def row(idx, oper, admin="up", **evidence):
            return replace(sample,index=idx,name=f"Eth{idx}",oper_status=oper,
                           admin_status=admin,parent_index=None,**evidence)
        rows=[row(1,"up"),row(2,"down"),row(3,"down","down"),row(4,"unknown"),
              row(5,"testing"),row(6,"dormant"),row(7,"notPresent"),row(8,"lowerLayerDown"),
              row(9,"down",link_status="up",link_status_source="Vendor PHY",
                  protocol_status="down",protocol_status_source="Vendor protocol"),
              row(10,"up",link_status="down",link_status_source="Vendor PHY",
                  protocol_status="up",protocol_status_source="Vendor protocol"),
              row(11,"up",protocol_status="up",protocol_status_source="IF-MIB ifOperStatus"),
              row(12,"up",link_status="up",link_status_source="Vendor same source",
                  protocol_status="up",protocol_status_source="Vendor same source"),
              row(13,"up",protocol_status="up",protocol_status_source=" "),
              row(14,"unknown","down"),
              row(15,"down","down",link_status="up",link_status_source="Vendor PHY")]
        self.assertEqual([status(r) for r in rows],
                         ["up","down","*down","unknown","testing","dormant","notPresent","down",
                          "up","down","up","up","up","*down","*down"])
        self.assertEqual([protocol(r) for r in rows], [None]*8+["down","up"]+[None]*5)
        result=query_interfaces(rows,size=50)
        self.assertEqual(result["counts"]["up"],5)
        self.assertEqual(result["counts"]["down"],3)
        self.assertEqual(result["counts"]["other"],7)
        for direction, ordered in (("asc",[9,10]),("desc",[10,9])):
            ordered_rows=query_interfaces(rows,size=50,sort="protocol",direction=direction)["rows"]
            self.assertEqual([x["row"].index for x in ordered_rows[:2]],ordered)
        self.assertEqual({x["row"].index for x in query_interfaces(rows,size=50,filter_key="down")["rows"]},{2,8,10})
