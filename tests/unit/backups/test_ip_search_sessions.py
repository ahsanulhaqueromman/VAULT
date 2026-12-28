import unittest
from unittest.mock import patch

from application.backups.ip_search import IpSearchSessions
from domain.shared.errors import Conflict, ValidationError
from tests.unit.backups.test_ip_search import CISCO, HUAWEI, JUNOS, MIKROTIK


class FakeQueries:
    def __init__(self):
        self.read=[]
    def ip_search_configs(self,masked,history):
        for dev,text,latest in [("cisco",CISCO,True),("huawei",HUAWEI,True),
                                ("huawei",HUAWEI,False),("juniper",JUNOS,True),("mikrotik",MIKROTIK,True)]:
            if not latest and not history:
                continue
            info={"file":f"{dev}-{'new' if latest else 'old'}.txt","time":"2026-12-27 12:00:00","newest":latest,"owner_verified":True,"device_identity":"owner:"+dev}
            self.read.append((dev,latest,masked))
            yield dev,info,text


class SearchSessionTests(unittest.TestCase):
    def test_page_does_not_read_and_duplicates_across_steps(self):
        q=FakeQueries(); service=IpSearchSessions(q)
        with patch("application.backups.ip_search.SCAN_FILES",1):
            one=service.request(owner=1,masked=True,action="start",q="192.0.2.33",relation="exact")
            token=one["token"]
            self.assertEqual(len(q.read),1)
            self.assertFalse(one["done"])
            self.assertFalse(one["duplicate_complete"])
            page=service.request(owner=1,masked=True,action="page",token=token,page=1)
            self.assertEqual(len(q.read),1)
            self.assertEqual(page["rows"][0]["device"],"cisco")
            with self.assertRaises(Conflict):
                service.request(owner=2,masked=True,action="page",token=token)
            with self.assertRaises(Conflict):
                service.request(owner=1,masked=False,action="page",token=token)
            two=service.request(owner=1,masked=True,action="continue",token=token)
            self.assertEqual(len(q.read),2)
            rows=two["rows"]
            self.assertEqual(two["duplicate_candidates"],1)
            self.assertTrue(all(r["duplicate_candidate"] for r in rows))
            self.assertFalse(two["duplicate_complete"])
            while not two["done"]:
                two=service.request(owner=1,masked=True,action="continue",token=token)
            self.assertTrue(two["duplicate_complete"])
            self.assertEqual(two["matches"],4)
            self.assertEqual(len(q.read),4)
            self.assertTrue(all(r["duplicate_candidate"] for r in two["rows"]))

    def test_history_and_expiry_and_validation(self):
        q=FakeQueries();service=IpSearchSessions(q)
        out=service.request(owner=1,masked=True,action="start",q="192.0.2.33",scope="history")
        self.assertTrue(out["done"])
        self.assertEqual(out["matches"],5)
        self.assertEqual(out["duplicate_candidates"],0)
        self.assertFalse(out["duplicate_complete"])
        self.assertEqual(len(q.read),5)
        with patch("application.backups.ip_search.time.monotonic",return_value=service.entries[out["token"]].last+601):
            with self.assertRaises(Conflict):
                service.request(owner=1,masked=True,action="page",token=out["token"])
        with self.assertRaises(ValidationError):
            service.request(owner=1,masked=True,action="start",q="bad")
        self.assertEqual(len(q.read),5)

    def test_distinct_vrf_and_repeated_same_interface_not_duplicate(self):
        class Rows:
            def ip_search_configs(self,masked,history):
                for dev,cfg in [("a",CISCO+CISCO),("b",HUAWEI.replace("BLUE","RED"))]:
                    yield dev,{"file":"one.txt","time":"2026-12-27","newest":True,"owner_verified":True,"device_identity":"owner:"+dev},cfg
        out=IpSearchSessions(Rows()).request(owner=1,masked=True,action="start",q="192.0.2.33")
        self.assertTrue(out["done"])
        self.assertEqual(out["duplicate_candidates"],0)

    def test_resume_and_visible_eviction(self):
        class Rows:
            def ip_search_configs(self,masked,history):
                for i in range(230):
                    yield str(i),{"file":"one.txt","time":"2026-12-27","newest":True,"owner_verified":True,"device_identity":"owner:"+str(i)},CISCO
        service=IpSearchSessions(Rows())
        with patch("application.backups.ip_search.SCAN_FILES",70), patch("application.backups.ip_search.RETAIN_ROWS",100):
            out=service.request(owner=1,masked=True,action="start",q="192.0.2.33")
            token=out["token"]
            while not out["done"]:
                out=service.request(owner=1,masked=True,action="continue",token=token,page=1)
            self.assertEqual(out["matches"],230)
            self.assertTrue(out["older_evicted"])
            self.assertGreater(out["first_page"],1)
            self.assertEqual(out["duplicate_candidates"],1)
            self.assertTrue(out["duplicate_complete"])
            page=service.request(owner=1,masked=True,action="page",token=token,page=1)
            self.assertEqual(page["page"],page["first_page"])


    def test_unknown_folder_identity_never_claims_complete_duplicate_absence(self):
        class Rows:
            def ip_search_configs(self,masked,history):
                for dev in ("a","b"):
                    yield dev,{"file":"one.txt","time":"2026-12-27","newest":True},CISCO
        out=IpSearchSessions(Rows()).request(owner=1,masked=True,action="start",q="192.0.2.33")
        self.assertTrue(out["complete"])
        self.assertFalse(out["duplicate_complete"])
        self.assertEqual(out["duplicate_candidates"],1)
        self.assertTrue(all(r["duplicate_identity_uncertain"] for r in out["rows"]))
        self.assertTrue(all(not r["owner_verified"] for r in out["rows"]))

    def test_unknown_vrf_never_claims_complete_duplicate_absence(self):
        class Rows:
            def ip_search_configs(self,masked,history):
                cfg="interface Vlan12\n ip address 192.0.2.33 255.255.255.0\n vrf forwarding BLUE\n vrf forwarding RED\n!"
                yield "a",{"file":"one.txt","time":"2026-12-27","newest":True,
                           "owner_verified":True,"device_identity":"owner:a"},cfg
        out=IpSearchSessions(Rows()).request(owner=1,masked=True,action="start",q="192.0.2.33")
        self.assertTrue(out["complete"])
        self.assertTrue(out["vrf_uncertain"])
        self.assertFalse(out["duplicate_complete"])
        self.assertEqual(out["duplicate_candidates"],0)

    def test_auto_unique_matching_devices_across_batches_history_and_aliases(self):
        class Entries:
            def __init__(self): self.read=[]
            def ip_search_configs(self,masked,history):
                for name,owner,verified,address in [("OldName","same",True,"192.0.10.10"),("Other","other",True,"10.10.0.7"),("NewName","same",True,"192.0.10.10"),("Unknown","unknown",False,"10.10.1.8"),("NoMatch","nonmatch",True,"172.16.5.6")]:
                    self.read.append(name)
                    yield name,{"file":name+".txt","time":"2026-12-27","owner_verified":verified,"device_identity":owner,"newest":True},f"interface Vlan11\n ip address {address} 255.255.255.0\n"
        q=Entries(); service=IpSearchSessions(q)
        with patch("application.backups.ip_search.SCAN_FILES",1):
            result=service.request(owner=1,masked=True,q="10.10",relation="auto",scope="history")
            self.assertEqual(result["matched_devices"],1)
            self.assertFalse(result["matched_devices_complete"])
            token=result["token"]
            page=service.request(owner=1,masked=True,action="page",token=token)
            self.assertEqual(len(q.read),1)
            self.assertEqual(page["matched_devices"],1)
            while not result["done"]: result=service.request(owner=1,masked=True,action="continue",token=token)
        self.assertEqual((result["matched_devices"],result["matched_unverified_folders"],result["matches"]),(2,1,4))
        self.assertFalse(result["matched_devices_complete"])
        rows={r["device"]:r for r in result["rows"]}
        self.assertEqual(rows["OldName"]["device_group"],rows["NewName"]["device_group"])
        self.assertNotEqual(rows["OldName"]["device_group"],rows["Other"]["device_group"])
        self.assertFalse(any("device_identity" in r for r in result["rows"]))

    def test_duplicate_peer_counts_and_locations_across_batches_without_aliases(self):
        class Entries:
            def ip_search_configs(self,masked,history,latest_first_skip=None):
                records=[("First","owner:1",True,"Vlan11","BLUE",True),("Alias","owner:1",True,"Vlan11","BLUE",True),
                         ("Second","owner:2",True,"Eth-Trunk72","BLUE",True),("SameDevice","owner:2",True,"Vlan12","BLUE",True),
                         ("Third","owner:3",True,"Gi0/3","BLUE",True),("Fourth","owner:4",True,"Gi0/4","BLUE",True),
                         ("Fifth","owner:5",True,"Gi0/5","BLUE",True),("Sixth","owner:6",True,"Gi0/6","BLUE",True),
                         ("UnknownOwner","folder:unknown",False,"Vlan90","BLUE",True),("OtherVRF","owner:7",True,"Vlan11","RED",True),
                         ("Historical","owner:8",True,"Vlan11","BLUE",False)]
                for name,identity,verified,iface,vrf,newest in records:
                    yield name,{"file":name+".txt","time":"2026-12-27","owner_verified":verified,"device_identity":identity,"newest":newest},f"interface {iface}\n ip vrf forwarding {vrf}\n ip address 10.252.2.190 255.255.255.252\n"
        service=IpSearchSessions(Entries())
        with patch("application.backups.ip_search.SCAN_FILES",1):
            initial=service.request(owner=1,masked=True,q="10.252.2.190",relation="auto",scope="latest_first",size=50)
            self.assertFalse(initial["rows"][0]["duplicate_candidate"])
            token=initial["token"]
            while not initial["done"]: initial=service.request(owner=1,masked=True,action="continue",token=token,size=50)
        by={r["device"]:r for r in initial["rows"]}
        first=by["First"]
        self.assertTrue(first["duplicate_candidate"])
        self.assertEqual((first["duplicate_peer_count"],first["duplicate_verified_device_count"],first["duplicate_unverified_folder_count"]),(7,6,1))
        self.assertTrue(first["duplicate_peer_examples_limited"])
        self.assertFalse(first["duplicate_peer_count_complete"])
        self.assertEqual(first["duplicate_peers"][0]["device"],"Second")
        self.assertEqual(first["duplicate_peers"][0]["interface"],"Eth-Trunk72")
        self.assertNotIn("Alias",[p["device"] for p in first["duplicate_peers"]])
        self.assertTrue(by["SameDevice"]["duplicate_candidate"])
        self.assertTrue(by["UnknownOwner"]["duplicate_identity_uncertain"])
        self.assertFalse(by["OtherVRF"]["duplicate_candidate"])
        self.assertFalse(by["Historical"]["duplicate_candidate"])
        with patch("application.backups.ip_search.DUPLICATE_ASSIGNMENTS",2):
            bounded=IpSearchSessions(Entries()).request(owner=1,masked=True,q="10.252.2.190",relation="auto",scope="latest_first",size=50)
        self.assertTrue(bounded["duplicate_budget_reached"])
        self.assertFalse(bounded["duplicate_complete"])
