import hashlib
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase
from infrastructure.accounts.models import User
from infrastructure.backups import envelope, repositories as storage
from tests.unit.backups.test_ip_search import CISCO, HUAWEI


class IPSubnetSearchTests(TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base=Path(temp.name)
        self.root=base/"backups"
        override=self.settings(BACKUP_DIR=self.root,FERNET_KEY_FILE=base/"secret.key")
        override.enable()
        self.addCleanup(override.disable)
        self.operator=User.objects.create(username="ip-operator",role="operator")
        self.viewer=User.objects.create(username="ip-viewer",role="viewer")
        self.admin=User.objects.create(username="ip-admin",role="admin")
        self.cisco=CISCO+"snmp-server community 192.0.2.33 RO\n"
        self.latest=self.write("Cisco","20261227_120000",self.cisco,encrypted=True)
        self.older=self.write("Cisco","20261226_120000","interface Vlan20\n ip address 192.0.2.99 255.255.255.0\n")
        self.huawei=self.write("Huawei","20261227_130000",HUAWEI)
    def write(self,device,stamp,text,encrypted=False):
        folder=self.root/device
        folder.mkdir(parents=True,exist_ok=True)
        path=folder/f"{device}_{stamp}.txt"
        data=text.encode()
        path.write_bytes(envelope.seal(data) if encrypted else data)
        return path

    def search(self,data):
        return self.client.post("/api/config-ip-search",data,content_type="application/json",secure=True)

    def test_actual_api_latest_permissions_paging_and_verified_viewer_line(self):
        before={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.latest,self.older,self.huawei)}
        self.client.force_login(self.viewer)
        self.assertEqual(self.search({"q":"192.0.2.33"}).status_code,403)
        self.client.force_login(self.operator)
        with patch.object(storage,"read_text",wraps=storage.read_text) as reads:
            response=self.search({"q":"192.0.2.33","relation":"exact","scope":"latest"})
            self.assertEqual(response.status_code,200,response.content)
            data=response.json()
            self.assertTrue(data["complete"])
            self.assertEqual((data["files"],data["matches"],data["duplicate_candidates"]),(2,2,1))
            self.assertEqual(reads.call_count,2)
            self.assertTrue(all(row["kind"]=="assigned" and row["duplicate_candidate"] for row in data["rows"]))
            self.assertNotIn("snmp-server",str(data["rows"]))
            page=self.search({"action":"page","token":data["token"],"page":1,"size":10})
            self.assertEqual(page.json()["rows"],data["rows"])
            self.assertEqual(reads.call_count,2)
        row=next(r for r in data["rows"] if r["device"]=="Cisco")
        url=f"/api/backups/{row['device']}/{row['file']}"
        reply=self.client.get(url,{"line":row["line"],"line_key":row["digest"]},secure=True)
        self.assertEqual(reply.status_code,200)
        self.assertEqual(reply.content.decode(),self.cisco)
        self.assertEqual(self.client.get(url,{"line":row["line"],"line_key":"0"*64},secure=True).status_code,409)
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get(url,{"line":row["line"],"line_key":row["digest"]},secure=True).status_code,403)
        self.assertEqual(self.client.get(url,secure=True).content.decode(),self.cisco)
        self.client.force_login(self.operator)
        hist=self.search({"q":"192.0.2.99","scope":"history","relation":"exact"}).json()
        self.assertEqual((hist["matches"],hist["files"]),(1,3))
        self.assertFalse(hist["rows"][0]["newest"])
        self.assertFalse(hist["duplicate_complete"])
        self.client.force_login(self.admin)
        self.assertEqual(self.search({"action":"page","token":data["token"]}).status_code,409)
        admin=self.search({"q":"192.0.2.33","scope":"latest","relation":"exact"}).json()
        self.assertEqual(admin["matches"],3)
        self.assertEqual(admin["duplicate_candidates"],1)
        self.assertTrue(any(r["kind"]=="reference" and "snmp-server" in r["text"] for r in admin["rows"]))
        old_text=self.client.post("/api/config-search",{"q":"snmp-server community"},content_type="application/json",secure=True)
        self.assertEqual(old_text.status_code,200)
        self.assertEqual(old_text.json()["matched"],1)
        self.assertEqual(before,{p:hashlib.sha256(p.read_bytes()).hexdigest() for p in before})

    def test_unreadable_latest_and_changed_exact_line_fail_closed(self):
        bad=self.root/"Broken"
        bad.mkdir()
        (bad/"broken_20261227_150000.txt").write_bytes(envelope.MAGIC+b"unreadable")
        self.client.force_login(self.operator)
        found=self.search({"q":"192.0.2.33","relation":"exact"}).json()
        self.assertTrue(found["done"])
        self.assertFalse(found["complete"])
        self.assertEqual(found["skipped"],1)
        self.assertFalse(found["duplicate_complete"])
        row=next(r for r in found["rows"] if r["device"]=="Huawei")
        self.huawei.write_text(HUAWEI.replace("192.0.2.33","192.0.2.77"))
        self.assertEqual(self.client.get(f"/api/backups/Huawei/{row['file']}",{"line":row["line"],"line_key":row["digest"]},secure=True).status_code,409)

    def test_renamed_folders_latest_owner_and_uncertain_identity(self):
        from infrastructure.backups.models import BackupLog
        from django.utils import timezone
        # Two different names in inventory history, same management address.
        self.write("OldName","20261226_150000","interface Vlan11\n ip address 198.51.100.33 255.255.255.0\n")
        self.write("NewName","20261227_150000","interface Vlan12\n ip address 198.51.100.33 255.255.255.0\n")
        BackupLog.objects.create(name="OldName",ip="192.0.2.150",status="SUCCESS",ts=timezone.now())
        BackupLog.objects.create(name="NewName",ip="192.0.2.150",status="SUCCESS",ts=timezone.now())
        self.client.force_login(self.operator)
        newest=self.search({"q":"198.51.100.33","relation":"exact","scope":"latest"}).json()
        self.assertEqual([r["device"] for r in newest["rows"]],["NewName"])
        self.assertEqual(newest["duplicate_candidates"],0)
        self.assertTrue(newest["duplicate_complete"])
        self.assertTrue(newest["rows"][0]["owner_verified"])
        historical=self.search({"q":"198.51.100.33","relation":"exact","scope":"history"}).json()
        self.assertEqual({r["device"] for r in historical["rows"]},{"OldName","NewName"})
        self.assertFalse(historical["duplicate_complete"])
        self.assertEqual(historical["duplicate_candidates"],0)
        self.write("UnownedImport","20261227_160000","interface Vlan13\n ip address 198.51.100.33 255.255.255.0\n")
        uncertain=self.search({"q":"198.51.100.33","relation":"exact","scope":"latest"}).json()
        self.assertEqual({r["device"] for r in uncertain["rows"]},{"NewName","UnownedImport"})
        self.assertEqual(uncertain["duplicate_candidates"],1)
        self.assertFalse(uncertain["duplicate_complete"])
        unowned=next(r for r in uncertain["rows"] if r["device"]=="UnownedImport")
        self.assertFalse(unowned["owner_verified"])
        self.assertTrue(unowned["duplicate_identity_uncertain"])
        self.assertNotIn("device_identity",unowned)

    def test_partial_prefix_api_modes_are_series_not_cidr_analysis(self):
        self.client.force_login(self.viewer)
        self.assertEqual(self.search({"q":"192.0.2","relation":"contained"}).status_code,403)
        self.client.force_login(self.operator)
        evidence=lambda rows:{(r["device"],r["file"],r["line"],r["token"],r["address"],r["network"],r["kind"]) for r in rows}
        for scope in ("latest","history"):
            first=None
            for mode in ("contained","exact","overlap"):
                shorter=self.search({"q":"192.0.2.","relation":mode,"scope":scope})
                explicit=self.search({"q":"192.0.2.0/24","relation":mode,"scope":scope})
                self.assertEqual(shorter.status_code,200,shorter.content)
                self.assertEqual(explicit.status_code,200,explicit.content)
                a,b=shorter.json(),explicit.json()
                self.assertEqual(a["query"],"192.0.2.0/24")
                self.assertTrue(a["partial_octets"])
                self.assertFalse(b["partial_octets"])
                self.assertTrue(all(r["address"].startswith("192.0.2.") and r["relation"]=="IPv4 prefix" for r in a["rows"]))
                if first is None:first=a
                else:
                    self.assertEqual(a["rows"],first["rows"])
                    self.assertEqual(a["duplicate_candidates"],first["duplicate_candidates"])
                    self.assertEqual(a["duplicate_complete"],first["duplicate_complete"])
                if mode=="exact":
                    self.assertLessEqual(evidence(b["rows"]),evidence(a["rows"]))
                else:
                    self.assertLessEqual(evidence(a["rows"]),evidence(b["rows"]))
        self.assertEqual(self.search({"q":"192.999","relation":"contained"}).status_code,400)

    def test_auto_prefix_suffix_duplicate_candidates_and_distinct_owner_count(self):
        from infrastructure.backups.models import BackupLog
        from django.utils import timezone
        cfg=lambda ip:f"interface Vlan11\n ip address {ip} 255.255.255.0\n"
        for name,owner,ip in [("AliasOld","192.0.2.201","192.0.10.10"),("AliasNew","192.0.2.201","192.0.10.10"),("Peer","192.0.2.202","192.0.10.10"),("Prefix","192.0.2.203","10.10.1.5"),("NoMatch","192.0.2.204","110.10.1.5")]:
            self.write(name,"20261226_150000" if name=="AliasOld" else "20261227_150000",cfg(ip))
            BackupLog.objects.create(name=name,ip=owner,status="SUCCESS",ts=timezone.now())
        self.client.force_login(self.operator)
        latest=self.search({"q":"10.10","relation":"auto"}).json()
        self.assertEqual((latest["matched_devices"],latest["matches"],latest["duplicate_candidates"]),(3,3,1))
        self.assertTrue(latest["matched_devices_complete"])
        self.assertEqual(latest["prefix_network"],"10.10.0.0/16")
        self.assertEqual(latest["suffix"],"10.10")
        self.assertTrue(all(r["duplicate_candidate"] for r in latest["rows"] if r["address"]=="192.0.10.10"))
        hist=self.search({"q":"10.10","relation":"auto","scope":"history"}).json()
        self.assertEqual((hist["matched_devices"],hist["matches"],hist["duplicate_candidates"]),(3,4,0))
        aliases=[r for r in hist["rows"] if r["device"].startswith("Alias")]
        self.assertEqual(len({r["device_group"] for r in aliases}),1)

    def test_auto_host_bit_cidr_mask_difference_and_ambiguous_history_owner(self):
        from infrastructure.backups.models import BackupLog
        from django.utils import timezone
        for i,(name,ip,mask) in enumerate([("Host30","10.252.2.190","255.255.255.252"),("Host24","10.252.2.190","255.255.255.0"),("OtherHost","10.252.2.189","255.255.255.252")]):
            self.write(name,"20261227_150000",f"interface Vlan10\n ip address {ip} {mask}\n")
            BackupLog.objects.create(name=name,ip="192.0.2."+str(210+i),status="SUCCESS",ts=timezone.now())
        self.write("RouteOnly","20261227_150000","ip route 10.252.2.188 255.255.255.252 192.0.2.1\n")
        BackupLog.objects.create(name="RouteOnly",ip="192.0.2.220",status="SUCCESS",ts=timezone.now())
        self.client.force_login(self.operator)
        result=self.search({"q":"10.252.2.190/30","relation":"auto"}).json()
        self.assertEqual((result["query"],result["prefix_network"],result["duplicate_candidates"]),("10.252.2.190/30","10.252.2.188/30",1))
        self.assertEqual({r["relation"] for r in result["rows"] if r["duplicate_candidate"]},{"exact assigned host/prefix","exact assigned host, different prefix"})
        candidates={r["device"]:r for r in result["rows"] if r["duplicate_candidate"]}
        self.assertEqual(candidates["Host30"]["duplicate_peer_count"],1)
        self.assertEqual(candidates["Host30"]["duplicate_peers"][0]["device"],"Host24")
        self.assertEqual(candidates["Host30"]["duplicate_peers"][0]["interface"],"Vlan10")
        self.assertEqual(candidates["Host30"]["duplicate_peers"][0]["network"],"10.252.2.0/24")
        self.assertFalse(next(r["duplicate_candidate"] for r in result["rows"] if r["kind"]=="route"))
        BackupLog.objects.create(name="Host30",ip="192.0.2.230",status="SUCCESS",ts=timezone.now())
        hist=self.search({"q":"10.252.2.190/30","relation":"auto","scope":"history"}).json()
        self.assertEqual(hist["matched_unverified_folders"],1)
        self.assertFalse(hist["matched_devices_complete"])

    def test_latest_first_reads_no_older_if_latest_matches_and_labels_historical(self):
        from infrastructure.backups.models import BackupLog
        from django.utils import timezone
        cfg=lambda ip:f"interface Vlan10\n ip address {ip} 255.255.255.0\n"
        q="10.99.42.88"
        paths={}
        for name,stamp,ip in [("OldAlias","20261226_150000",q),("Current","20261227_150000",q),("Historic","20261227_150000","172.18.1.9"),("Historic","20261226_150000",q),("Historic","20261225_150000",q),("Corrupt","20261227_150000",q),("Corrupt","20261226_150000",q)]:
            paths[name,stamp]=self.write(name,stamp,cfg(ip))
        paths["Corrupt","20261227_150000"].write_bytes(envelope.MAGIC+b"invalid")
        for name,owner in [("OldAlias","192.0.2.221"),("Current","192.0.2.221"),("Historic","192.0.2.222"),("Corrupt","192.0.2.223")]:
            BackupLog.objects.create(name=name,ip=owner,status="SUCCESS",ts=timezone.now())
        self.client.force_login(self.operator)
        with patch.object(storage,"read_text",wraps=storage.read_text) as reads:
            reply=self.search({"q":q,"scope":"latest_first","relation":"auto"})
            self.assertEqual(reply.status_code,200,reply.content)
            r=reply.json()
            readpaths={str(call.args[0]) for call in reads.call_args_list}
            self.assertNotIn(str(paths["OldAlias","20261226_150000"]),readpaths)
            self.assertNotIn(str(paths["Historic","20261225_150000"]),readpaths)
            self.assertIn(str(paths["Historic","20261227_150000"]),readpaths)
            self.assertIn(str(paths["Historic","20261226_150000"]),readpaths)
            self.assertEqual((r["matched_devices"],r["matched_current_devices"],r["matched_historical_devices"],r["matched_latest_unverified_devices"]),(3,1,1,1))
            self.assertFalse(r["complete"])
            self.assertEqual(r["duplicate_candidates"],0)
            found={row["device"]:row for row in r["rows"]}
            self.assertTrue(found["Current"]["newest"])
            self.assertFalse(found["Historic"]["newest"])
            self.assertFalse(found["Historic"]["latest_unverified"])
            self.assertTrue(found["Corrupt"]["latest_unverified"])
            self.assertTrue(found["Historic"]["file"].endswith("20261226_150000.txt"))
            self.assertFalse(any(x["duplicate_candidate"] for x in r["rows"]))
            before=reads.call_count
            self.assertEqual(self.search({"action":"page","token":r["token"]}).status_code,200)
            self.assertEqual(reads.call_count,before)

    def test_bgp_reference_and_same_device_distinct_interfaces(self):
        from infrastructure.backups.models import BackupLog
        from django.utils import timezone
        self.write("RouterBGP","20261227_150000","router bgp 65000\n neighbor 10.252.2.190 remote-as 65001\n network 10.252.2.188 mask 255.255.255.252\n!\ninterface Vlan1\n ip address 10.252.2.190 255.255.255.252\n!\ninterface Vlan2\n ip address 10.252.2.190 255.255.255.252\n")
        BackupLog.objects.create(name="RouterBGP",ip="192.0.2.230",status="SUCCESS",ts=timezone.now())
        self.client.force_login(self.operator)
        result=self.search({"q":"10.252.2.190","scope":"latest_first","relation":"auto"}).json()
        rows=[r for r in result["rows"] if r["device"]=="RouterBGP"]
        self.assertEqual(len(rows),4)
        ref=[r for r in rows if r["kind"]=="reference"]
        self.assertEqual(len(ref),2)
        self.assertFalse(any(r["duplicate_candidate"] or r["interface"] for r in ref))
        assigned={r["interface"]:r for r in rows if r["kind"]=="assigned"}
        self.assertEqual(assigned["Vlan1"]["duplicate_peers"][0]["interface"],"Vlan2")
        self.assertEqual(assigned["Vlan1"]["duplicate_verified_device_count"],1)
        self.assertEqual(assigned["Vlan1"]["duplicate_peer_count"],1)

    def test_encrypted_candidate_index_cold_warm_role_and_exact_parity(self):
        from infrastructure.backups import ip_candidate_index as index
        rare="198.18.100.1"
        self.write("SecretOnly","20261227_150000",f"hostname test\nsnmp-server community {rare} RO\n",encrypted=True)
        self.client.force_login(self.operator)
        with patch.object(storage,"read_text",wraps=storage.read_text) as reads:
            cold=self.search({"q":rare,"relation":"auto","scope":"latest_first"}).json()
            self.assertEqual(cold["matches"],0)
            self.assertEqual(cold["indexed_negatives"],0)
            self.assertTrue(cold["complete"])
            self.assertGreater(reads.call_count,0)
            before=reads.call_count
            warm=self.search({"q":rare,"relation":"auto","scope":"latest_first"}).json()
            self.assertEqual(warm["matches"],0)
            self.assertEqual(warm["indexed_negatives"],warm["files"])
            self.assertEqual(reads.call_count,before)
        derivative=index.sidecar(self.latest,True)
        self.assertTrue(derivative.is_file())
        self.assertTrue(derivative.read_bytes().startswith(b"VAULT-IP-CANDIDATES-ENC-1\n"))
        self.assertNotIn(b"192.0.2.33",derivative.read_bytes())
        self.assertEqual(derivative.stat().st_mode & 0o777,0o600)
        with patch.object(index,"probe",return_value=(False,None)):
            base=self.search({"q":"192.0.2.33","relation":"auto","scope":"latest_first"}).json()
        optimized=self.search({"q":"192.0.2.33","relation":"auto","scope":"latest_first"}).json()
        self.assertEqual(base["rows"],optimized["rows"])
        self.assertEqual(base["duplicate_candidates"],optimized["duplicate_candidates"])
        self.client.force_login(self.admin)
        admin=self.search({"q":rare,"relation":"auto","scope":"latest_first"}).json()
        self.assertTrue(any(r["device"]=="SecretOnly" and r["kind"]=="reference" for r in admin["rows"]))
        import ipaddress,json
        secret_path=self.root/"SecretOnly"/"SecretOnly_20261227_150000.txt"
        hidden_integer=int(ipaddress.ip_address(rare))
        for masked in (False,True):
            payload=json.loads(envelope.open_ip_index(index.sidecar(secret_path,masked).read_bytes()))
            self.assertFalse(any(fact[1]==hidden_integer for fact in payload["facts"]))
            self.assertEqual(payload["opaque"],not masked)
        self.assertFalse(index.probe(secret_path,__import__("domain.backups.ip_search",fromlist=["parse_query"]).parse_query("198.18.200.2","auto"),False)[0])
        self.client.force_login(self.viewer)
        self.assertEqual(self.search({"q":rare}).status_code,403)

    def test_candidate_index_invalidates_on_ciphertext_and_key_changes(self):
        import os
        from cryptography.fernet import Fernet
        from django.conf import settings
        from domain.backups import ip_search
        from infrastructure.backups import ip_candidate_index as index
        q=ip_search.parse_query("198.18.200.10","auto")
        index.build(self.latest,storage.read_text)
        self.assertTrue(index.probe(self.latest,q,True)[0])
        derivative=index.sidecar(self.latest,True)
        data=derivative.read_bytes()
        derivative.write_bytes(data[:20]+b"broken")
        self.assertFalse(index.probe(self.latest,q,True)[0])
        index.build(self.latest,storage.read_text)
        key=Path(settings.FERNET_KEY_FILE)
        old=key.with_name(key.name+".old")
        old.write_bytes(key.read_bytes()); key.write_bytes(Fernet.generate_key()+b"\n")
        self.assertFalse(index.probe(self.latest,q,True)[0])
        self.assertIn("hostname",storage.read_text(self.latest))
        index.build(self.latest,storage.read_text)
        self.assertTrue(index.probe(self.latest,q,True)[0])
        old.unlink()
        self.assertFalse(index.probe(self.latest,q,True)[0])
        # Recreate valid source, then replace bytes with tampered ciphertext and
        # restore mtime: ctime and exact digest protect against stale negatives.
        self.latest.write_bytes(envelope.seal(self.cisco.encode()))
        index.build(self.latest,storage.read_text)
        stamp=self.latest.stat(); source=self.latest.read_bytes()
        self.latest.write_bytes(source[:-1]+bytes([source[-1]^1]))
        os.utime(self.latest,ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
        self.assertFalse(index.probe(self.latest,q,True)[0])
        self.client.force_login(self.operator)
        result=self.search({"q":q.text,"relation":"auto","scope":"latest_first"}).json()
        self.assertFalse(result["complete"])
        self.assertGreaterEqual(result["skipped"],1)

    def test_candidate_index_concurrent_writers_stale_capture_and_cleanup(self):
        from concurrent.futures import ThreadPoolExecutor
        from domain.backups import ip_search, secret_masking
        from infrastructure.backups import ip_candidate_index as index
        from unittest.mock import patch
        q=ip_search.parse_query("198.18.200.1","auto")
        _,writer=index.probe(self.latest,q,True)
        facts=ip_search.candidate_facts(secret_masking.mask(storage.read_text(self.latest)))
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _:writer(facts),range(8)))
        self.assertTrue(index.probe(self.latest,q,True)[0])
        self.assertFalse(any(self.latest.parent.glob("*.part-index")))
        index.remove(self.latest)
        _,stale=index.probe(self.latest,q,True)
        self.latest.write_bytes(envelope.seal(b"interface Vlan12\n ip address 198.18.200.1 255.255.255.0\n"))
        stale(facts)
        self.assertFalse(index.probe(self.latest,q,True)[0])
        index.build(self.latest,storage.read_text)
        self.assertFalse(index.probe(self.latest,q,True)[0])
        self.assertTrue(index.sidecar(self.latest,True).exists())
        self.assertTrue(index.sidecar(self.latest,False).exists())
        storage.delete_file(self.latest)
        self.assertFalse(index.sidecar(self.latest,True).exists())
        self.assertFalse(index.sidecar(self.latest,False).exists())
        # A new derivative may fail without changing the committed backup.
        with patch.object(envelope,"seal_ip_index",side_effect=OSError("simulated index failure")):
            index.build(self.huawei,storage.read_text)
        self.assertEqual(storage.read_text(self.huawei),HUAWEI)

    def test_candidate_index_ingestion_and_resumable_prebuild(self):
        from io import StringIO
        import re
        from django.core.management import call_command
        from infrastructure.backups import ip_candidate_index as index
        staged=storage.stage_backup("IndexIngestFixture","interface Vlan20\n ip address 10.10.10.7 255.255.255.0\n")
        storage.publish_staged(staged)
        storage.finalize_backup(staged)
        self.assertTrue(index.ready(staged.final))
        self.assertIn("10.10.10.7",storage.read_text(staged.final))
        # Force a derivative failure; original committed backup remains valid.
        failed=storage.stage_backup("IndexFailureFixture","interface Vlan20\n ip address 10.20.10.7 255.255.255.0\n")
        storage.publish_staged(failed)
        with patch.object(envelope,"seal_ip_index",side_effect=OSError("synthetic test")):
            storage.finalize_backup(failed)
        self.assertIn("10.20.10.7",storage.read_text(failed.final))
        self.assertFalse(index.ready(failed.final))
        cursor=""; checked=0
        for _ in range(12):
            out=StringIO();call_command("build_ip_index",limit=1,seconds=10,cursor=cursor,stdout=out)
            output=out.getvalue(); checked+=int(re.search(r"Checked=(\d+)",output).group(1))
            marker=re.search(r"Continue with --cursor (\S+)",output)
            if not marker: break
            cursor=marker.group(1)
        else: self.fail("Backfill did not complete")
        self.assertEqual(checked,5)
        self.assertTrue(all(index.ready(path) for path in (self.latest,self.older,self.huawei,staged.final,failed.final)))

    def test_ip_input_validation_never_reads_or_creates_scan(self):
        self.client.force_login(self.operator)
        with patch.object(storage,"read_text",wraps=storage.read_text) as reads:
            for value in ("arbitrary text","999.1","10..2","10.10/16","10.1.2.3.4", "2001:db8::gg", "1/33"):
                response=self.search({"q":value,"relation":"auto","scope":"latest_first"})
                self.assertEqual(response.status_code,400,response.content)
                self.assertIn("Enter a valid IP address, subnet or partial IP",str(response.content))
            self.assertEqual(reads.call_count,0)

    def test_adaptive_probe_only_bypasses_after_observed_positive_sample(self):
        from infrastructure.backups import ip_candidate_index as index
        from domain.backups.ip_search import parse_query
        q=parse_query("10","auto")
        plan=index.AdaptiveProbe()
        with patch.object(index,"probe",return_value=(False,None)) as calls:
            self.assertTrue(all(not plan.check(self.latest,q,True)[2] for _ in range(16)))
            self.assertTrue(all(plan.check(self.latest,q,True)[2] for _ in range(48)))
            self.assertEqual(calls.call_count,16)
            self.assertFalse(plan.check(self.latest,q,True)[2])
        plan=index.AdaptiveProbe()
        with patch.object(index,"probe",return_value=(True,None)) as calls:
            self.assertTrue(all(plan.check(self.latest,q,True)==(True,None,False) for _ in range(80)))
            self.assertEqual(calls.call_count,80)

    def test_partial_series_does_not_hide_historical_match_behind_default_route(self):
        from infrastructure.backups.models import BackupLog
        from infrastructure.backups import ip_candidate_index as index
        from django.utils import timezone
        broad="ip route 0.0.0.0 0.0.0.0 192.0.2.1\nip prefix-list BOGON permit 10.0.0.0/8\nip route 10.30.0.0 255.255.0.0 192.0.2.1\n"
        paths=[]
        def save(name,stamp,text):
            p=self.write(name,stamp,text,encrypted=True);paths.append(p);return p
        save("CurrentSeries","20261227_150000","interface Vlan30\n ip address 10.30.252.45 255.255.255.0\n!\nrouter bgp 65000\n neighbor 172.10.30.252 remote-as 65001\n")
        save("PeerSeries","20261227_150000","interface Vlan31\n ip address 10.30.252.45 255.255.255.252\n")
        save("HistoricSeries","20261227_150000",broad)
        old=save("HistoricSeries","20261226_150000","interface Vlan32\n ip address 10.30.252.46 255.255.255.0\n")
        save("BroadOnly","20261227_150000",broad)
        for i,name in enumerate(("CurrentSeries","PeerSeries","HistoricSeries","BroadOnly")):
            BackupLog.objects.create(name=name,ip=f"192.0.2.{240+i}",status="SUCCESS",ts=timezone.now())
        for p in paths:self.assertTrue(index.build(p,storage.read_text))
        self.client.force_login(self.operator)
        q={"q":"10.30.252","scope":"latest_first","relation":"auto"}
        with patch.object(index,"probe",return_value=(False,None)):
            baseline=self.search(q).json()
        warm=self.search(q).json()
        self.assertEqual(baseline["rows"],warm["rows"])
        self.assertGreater(warm["indexed_negatives"],0)
        self.assertEqual((warm["matches"],warm["matched_devices"],warm["matched_current_devices"],warm["matched_historical_devices"],warm["duplicate_candidates"]),(4,3,2,1,1))
        self.assertTrue(warm["partial_octets"]);self.assertEqual(warm["prefix_octets"],"10.30.252")
        self.assertNotIn("BroadOnly",{r["device"] for r in warm["rows"]})
        history=next(r for r in warm["rows"] if r["device"]=="HistoricSeries")
        self.assertFalse(history["newest"]);self.assertEqual(history["file"],old.name)
        self.assertEqual(history["line"],2);self.assertIn("10.30.252.46",history["text"])
        self.assertEqual({r["address"] for r in warm["rows"]},{"10.30.252.45","172.10.30.252","10.30.252.46"})
        explicit=self.search({**q,"q":"10.30.252.0/24"}).json()
        self.assertFalse(explicit["partial_octets"])
        self.assertTrue(any(r["device"]=="BroadOnly" and r["relation"]=="network contains query" for r in explicit["rows"]))
        for raw, expected in (("10.30.252.0/24", 3), ("10.30.252.46", 1)):
            with self.subTest(query=raw):
                direct = {**q, "q":raw, "relation":"direct"}
                with patch.object(index, "probe", return_value=(False, None)):
                    baseline = self.search(direct).json()
                indexed = self.search(direct).json()
                self.assertEqual(indexed["rows"], baseline["rows"])
                self.assertGreater(indexed["indexed_negatives"], 0)
                self.assertEqual(indexed["matched_devices"], expected)
                self.assertEqual(indexed["matched_historical_devices"], 1)
                self.assertNotIn("BroadOnly", {r["device"] for r in indexed["rows"]})
                historic, = [r for r in indexed["rows"] if r["device"] == "HistoricSeries"]
                self.assertEqual((historic["file"], historic["address"]), (old.name, "10.30.252.46"))
                self.assertEqual(indexed["networks"], baseline["networks"])
                self.assertTrue(any(n["device"]=="BroadOnly" and n["network"]=="10.30.0.0/16"
                                    for n in indexed["networks"]))
                self.assertFalse(any(n["network"]=="0.0.0.0/0" for n in indexed["networks"]))
                self.assertEqual(indexed["kinds"]["assigned"],expected)
                self.assertEqual(indexed["exact_assignments"],int(raw=="10.30.252.46"))
