"""Real latest-backup scan, encryption, permissions and pagination; synthetic files only."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from datetime import datetime, timedelta

from django.test import TestCase, TransactionTestCase
from django.utils import timezone

from infrastructure.accounts.models import User
from infrastructure.backups import duplicate_audit as audit, envelope, repositories as storage, ip_suggestions
from infrastructure.backups.models import BackupLog


class DuplicateAuditTests(TestCase):
    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        override=self.settings(BACKUP_DIR=self.base/"backups",FERNET_KEY_FILE=self.base/"secret.key")
        override.enable();self.addCleanup(override.disable)
        self.admin=User.objects.create(username="audit-admin",role="admin")
        self.operator=User.objects.create(username="audit-operator",role="operator")
        self.viewer=User.objects.create(username="audit-viewer",role="viewer")
        self.now=timezone.now()

    def write(self,name,owner,text,older=False,stamp=None):
        folder=storage.root()/name;folder.mkdir(parents=True,exist_ok=True)
        path=folder/f"{name}_{stamp or ('20261226_100000' if older else '20261227_100000')}.txt"
        path.write_bytes(envelope.seal(text.encode()))
        if owner:BackupLog.objects.create(name=name,ip=owner,status="SUCCESS",ts=self.now-timedelta(days=int(older)))
        storage._changed(path)
        return path

    def response(self,**params):
        return self.client.get("/api/config-ip-duplicates",params,secure=True)

    def build(self,limit=100,reset=False):
        return audit.maintain(limit=limit,seconds=30,force=True,reset=reset)

    def test_actual_assigned_interface_not_route_history_unknown_or_disabled(self):
        a=self.write("CoreA","192.0.2.10","interface Vlan10\n ip address 10.30.252.45 255.255.255.0\n ip vrf forwarding BLUE\n!\nsnmp-server community SECRET-VALUE RO\n")
        self.write("CoreB","192.0.2.11","interface Eth-Trunk100.10\n ip binding vpn-instance BLUE\n ip address 10.30.252.45 255.255.255.252\n#\n")
        self.write("OtherVRF","192.0.2.12","interface Vlan12\n ip vrf forwarding RED\n ip address 10.30.252.45 255.255.255.0\n")
        self.write("ReferenceOnly","192.0.2.13","router bgp 65000\n neighbor 10.30.252.45 remote-as 65001\n!\nip route 10.30.252.45 255.255.255.255 192.0.2.1\naccess-list 1 permit host 10.30.252.45\n")
        self.write("OldAlias","192.0.2.14","interface Vlan14\n ip vrf forwarding BLUE\n ip address 10.30.252.45 255.255.255.0\n",older=True)
        self.write("NewAlias","192.0.2.14","interface Vlan15\n ip vrf forwarding BLUE\n ip address 10.30.252.99 255.255.255.0\n")
        self.write("Unknown","192.0.2.15","interface Vlan15\n ip vrf forwarding BLUE\n ip vrf forwarding RED\n ip address 10.30.252.45 255.255.255.0\n")
        self.write("Disabled","192.0.2.16","interface Vlan16\n shutdown\n ip vrf forwarding BLUE\n ip address 10.30.252.45 255.255.255.0\n")
        self.write("Unverified",None,"interface Vlan17\n ip vrf forwarding BLUE\n ip address 10.30.252.45 255.255.255.0\n")
        self.client.force_login(self.viewer)
        self.assertEqual(self.response().status_code,403)
        self.client.force_login(self.operator)
        self.assertIsNone(self.response().json()["candidates"])
        self.assertEqual(self.build(limit=1)["state"],"building")
        partial=self.response().json()
        self.assertEqual(partial["state"],"building")
        self.assertFalse(partial["coverage"]["complete"])
        self.assertEqual(self.build()["state"],"ready")
        with patch.object(storage,"read_text",side_effect=AssertionError("Page must not read raw config")),patch.object(storage,"device_folders",side_effect=AssertionError("Page must not enumerate")):
            res=self.response()
            self.assertEqual(res.status_code,200,res.content)
            result=res.json()
        self.assertEqual(result["candidates"],1)
        self.assertEqual(result["coverage"]["unknown_vrf"],1)
        self.assertEqual(result["coverage"]["unverified_folders"],1)
        self.assertFalse(result["coverage"]["complete"])
        group=result["groups"][0]
        self.assertEqual((group["address"],group["vrf"],group["member_count"]),("10.30.252.45","BLUE",2))
        self.assertEqual({m["device"] for m in group["members"]},{"CoreA","CoreB"})
        first=next(m for m in group["members"] if m["device"]=="CoreA")
        self.assertEqual(first["line"],2)
        self.assertTrue(first["source_verified"])
        reply=self.client.get(f"/api/backups/CoreA/{a.name}",{"line":first["line"],"line_key":first["digest"]},secure=True)
        self.assertEqual(reply.status_code,200)
        self.client.force_login(self.admin)
        admin=self.response().json()
        self.assertEqual(admin["candidates"],result["candidates"])
        ready,_,_=audit._paths()
        data=ready.read_bytes()
        for value in (b"CoreA",b"10.30.252.45",b"192.0.2.10",b"SECRET-VALUE",b"Eth-Trunk100.10"):
            self.assertNotIn(value,data)
        self.assertEqual(ready.stat().st_mode&0o777,0o600)

    def test_same_owner_distinct_interfaces_duplicate_and_page_members(self):
        for i in range(11):
            # Same owner has six genuinely different interfaces for each address.
            text="".join(f"interface Vlan{n}\n ip address 10.44.{i}.1 255.255.255.0\n!\n" for n in range(1,7))
            self.write(f"Switch{i}",f"192.0.2.{100+i}",text)
        self.build()
        self.client.force_login(self.operator)
        a=self.response().json()
        self.assertTrue(a["coverage"]["complete"])
        self.assertEqual(a["candidates"],11)
        self.assertEqual(len(a["groups"]),10)
        g=a["groups"][0]
        self.assertEqual(g["member_count"],6)
        self.assertEqual(len(g["members"]),4)
        b=self.response(page=2,generation=a["coverage"]["generation"]).json()
        self.assertEqual(len(b["groups"]),1)
        self.assertNotIn(b["groups"][0]["id"],{x["id"] for x in a["groups"]})
        members=self.response(group=g["id"],generation=a["coverage"]["generation"]).json()
        self.assertEqual(len(members["members"]),6)
        self.assertEqual(len({m["interface"] for m in members["members"]}),6)
        self.assertEqual(self.response(page=0).status_code,400)
        self.assertEqual(self.response(group="bad").status_code,400)
        self.assertEqual(self.response(generation="0"*24).json()["state"],"changed")

    def test_stale_source_rebuild_reuses_unchanged_and_removes_candidate(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        a=self.write("A","192.0.2.10",text)
        self.write("B","192.0.2.11",text)
        self.build()
        self.client.force_login(self.operator)
        self.assertEqual(self.response().json()["candidates"],1)
        self.write("A","192.0.2.10","interface Vlan10\n ip address 10.44.1.2 255.255.255.0\n",stamp="20261228_100000")
        stale=self.response().json()
        self.assertTrue(stale["coverage"]["stale"])
        with patch.object(storage,"read_text",wraps=storage.read_text) as reads:
            ready=self.build()
            self.assertEqual(ready["reused"],1)
            self.assertEqual(reads.call_count,1)
        updated=self.response().json()
        self.assertTrue(updated["coverage"]["complete"])
        self.assertEqual(updated["candidates"],0)

    def test_changed_file_and_key_rotation_fail_closed(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        path=self.write("A","192.0.2.10",text)
        self.write("B","192.0.2.11",text)
        self.build()
        self.client.force_login(self.operator)
        # Out of band change, without generation marker.
        path.write_bytes(envelope.seal(text.replace("10.44.1.1","10.44.1.2").encode()))
        result=self.response().json()
        self.assertFalse(result["coverage"]["complete"])
        self.assertTrue(result["coverage"]["stale"])
        self.assertTrue(any(not x["source_verified"] for x in result["groups"][0]["members"]))
        (self.base/"secret.key").unlink()
        self.assertEqual(self.response().json()["state"],"unavailable")

    def test_source_budget_is_partial_not_false_zero_and_resume(self):
        self.write("A","192.0.2.10","interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n")
        self.write("B","192.0.2.11","interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n")
        self.client.force_login(self.operator)
        with patch.object(audit,"MAX_ASSIGNMENTS",1):
            self.assertEqual(self.build(limit=1)["state"],"building")
            self.assertEqual(self.build()["state"],"ready")
            result=self.response().json()
            self.assertFalse(result["coverage"]["complete"])
            self.assertTrue(result["coverage"]["capacity"])
            self.assertEqual(result["candidates"],0)

    def test_tick_source_bytes_checked_before_read_and_resume(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        a=self.write("A","192.0.2.10",text)
        self.write("B","192.0.2.11",text)
        with patch.object(audit,"MAX_SOURCE_BYTES",a.stat().st_size+1),patch.object(storage,"read_text",wraps=storage.read_text) as reads:
            self.assertEqual(self.build()["state"],"building")
            self.assertEqual(reads.call_count,1)
            self.assertEqual(self.build()["state"],"ready")
            self.assertEqual(reads.call_count,2)

    def test_interrupted_source_retries_without_partial_transaction(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text)
        self.write("B","192.0.2.11",text)
        self.assertEqual(self.build(limit=1)["scanned"],1)
        with patch.object(audit,"_insert",side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):self.build()
        self.assertEqual(self.build()["scanned"],2)
        self.client.force_login(self.operator)
        self.assertEqual(self.response().json()["candidates"],1)

    def test_delta_never_rebuilds_fleet_and_queue_is_encrypted(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text)
        self.write("B","192.0.2.11",text)
        self.write("SecretFolder","192.0.2.12",text.replace("10.44.1.1","10.44.1.3"))
        self.build()
        self.write("SecretFolder","192.0.2.12",text,stamp="20261228_100000")
        queue,_=audit._queue_paths()
        self.assertEqual(queue.stat().st_mode&0o777,0o600)
        self.assertNotIn(b"SecretFolder",queue.read_bytes())
        self.assertNotIn(b"192.0.2.12",queue.read_bytes())
        self.assertTrue(audit.page(masked=True)["coverage"]["stale"])
        with patch.object(audit,"_plan",side_effect=AssertionError("No fleet rescan")),patch.object(storage,"read_text",wraps=storage.read_text) as reads:
            ready=self.build()
            self.assertEqual(reads.call_count,1)
            self.assertEqual(ready["changed"],1)
        result=audit.page(masked=True)
        self.assertTrue(result["coverage"]["complete"])
        self.assertEqual(result["groups"][0]["member_count"],3)

    def test_delta_crash_before_commit_and_after_commit_before_ack(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text);self.write("B","192.0.2.11",text)
        self.build()
        self.write("A","192.0.2.10",text.replace("10.44.1.1","10.44.1.2"),stamp="20261228_100000")
        with patch.object(audit,"_insert",side_effect=RuntimeError("crash before commit")):
            with self.assertRaises(RuntimeError):self.build()
        old=audit.page(masked=True)
        self.assertEqual(old["candidates"],1)
        self.assertFalse(old["coverage"]["complete"])
        with patch.object(audit,"_ack",side_effect=RuntimeError("crash after commit")):
            with self.assertRaises(RuntimeError):self.build()
        committed=audit.page(masked=True)
        self.assertEqual(committed["candidates"],0)
        self.assertFalse(committed["coverage"]["complete"])
        self.assertTrue(audit._pending())
        with patch.object(audit,"_plan",side_effect=AssertionError("Replay is incremental")),patch.object(storage,"read_text",side_effect=AssertionError("Replay should reuse committed source")):
            self.build()
        result=audit.page(masked=True)
        self.assertTrue(result["coverage"]["complete"])
        self.assertEqual(result["candidates"],0)
        self.assertFalse(audit._pending())

    def test_new_events_during_initial_stage_are_not_acknowledged_or_claimed_complete(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text);self.write("B","192.0.2.11",text)
        self.assertEqual(self.build(limit=1)["state"],"building")
        self.write("C","192.0.2.12",text)
        self.build(limit=1)
        partial=audit.page(masked=True)
        self.assertEqual(partial["groups"][0]["member_count"],2)
        self.assertFalse(partial["coverage"]["complete"])
        self.assertTrue(audit._pending())
        self.build()
        ready=audit.page(masked=True)
        self.assertEqual(ready["groups"][0]["member_count"],3)
        self.assertTrue(ready["coverage"]["complete"])

    def test_alias_rename_deletion_and_ambiguous_ownership_are_incremental(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text)
        self.write("B","192.0.2.11",text)
        self.build()
        with patch.object(audit,"_plan",side_effect=AssertionError("No full rebuild")):
            latest=self.write("RenamedA","192.0.2.10",text.replace("10.44.1.1","10.44.1.2"),stamp="20261228_100000")
            self.build()
            self.assertEqual(audit.page(masked=True)["candidates"],0)
            # Removing latest alias snapshot restores the real previous saved assignment.
            storage.delete_file(latest);self.build()
            self.assertEqual(audit.page(masked=True)["candidates"],1)
            storage.delete_folders([storage.root()/"RenamedA"]);self.build()
            self.assertTrue(audit.page(masked=True)["coverage"]["complete"])
            # A second IP with good history for the same folder makes its ownership ambiguous.
            BackupLog.objects.create(name="A",ip="192.0.2.99",status="SUCCESS")
            audit.enqueue_folder("A");self.build()
            report=audit.page(masked=True)
            self.assertEqual(report["candidates"],0)
            self.assertFalse(report["coverage"]["complete"])
            self.assertEqual(report["coverage"]["unverified_folders"],1)
            # When the ambiguous old mapping disappears, the new verified owner is added.
            BackupLog.objects.filter(name="A",ip="192.0.2.10").delete()
            audit.enqueue_folder("A");self.build()
            report=audit.page(masked=True)
            self.assertEqual(report["groups"][0]["member_count"],2)
            self.assertEqual({m["device_ip"] for m in report["groups"][0]["members"]},{"192.0.2.99","192.0.2.11"})
            self.assertTrue(report["coverage"]["complete"])
            storage.delete_folders([storage.root()/"A"]);self.build()
            report=audit.page(masked=True)
            self.assertEqual(report["candidates"],0)
            self.assertEqual(report["coverage"]["total"],1)

    def test_queue_loss_forces_staged_reconciliation_and_retains_published_snapshot(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text);self.write("B","192.0.2.11",text)
        self.build()
        # Simulate a failed enqueue (disk/lock/quota), not just a normal marker.
        with patch.object(audit,"_queue",side_effect=OSError("queue write failed")):
            self.write("A","192.0.2.10",text.replace("10.44.1.1","10.44.1.2"),stamp="20261228_100000")
        self.assertFalse(audit.page(masked=True)["coverage"]["complete"])
        self.assertEqual(self.build(limit=1)["state"],"building")
        published=audit.page(masked=True)
        self.assertEqual(published["candidates"],1)
        self.assertFalse(published["coverage"]["complete"])
        self.build()
        ready=audit.page(masked=True)
        self.assertEqual(ready["candidates"],0)
        self.assertTrue(ready["coverage"]["complete"])

    def test_marker_only_change_is_not_absorbed_by_unrelated_pending_event(self):
        self._assert_unlinked_change_reconciles(False)

    def test_lost_enqueue_and_gap_is_not_absorbed_by_unrelated_pending_event(self):
        self._assert_unlinked_change_reconciles(True)

    def _assert_unlinked_change_reconciles(self,fail_queue):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text);self.write("B","192.0.2.11",text)
        self.write("C","192.0.2.12",text.replace("10.44.1.1","10.44.1.9"))
        self.build()
        self.write("C","192.0.2.12",text.replace("10.44.1.1","10.44.1.8"),stamp="20261228_110000")
        if fail_queue:
            with patch.object(audit,"_queue",side_effect=OSError("journal unavailable")),patch.object(audit,"mark_gap"):
                self.write("A","192.0.2.10",text.replace("10.44.1.1","10.44.1.2"),stamp="20261228_120000")
        else:
            path=storage.root()/"A"/"A_20261228_120000.txt"
            path.write_bytes(envelope.seal(text.replace("10.44.1.1","10.44.1.2").encode()))
            storage._invalidate()  # crash between marker and durable event
        self.assertEqual(len(audit._pending(10)),1)
        with patch.object(audit,"_plan",side_effect=AssertionError("First process valid unrelated event")):
            self.assertEqual(self.build()["state"],"building")
        stale=audit.page(masked=True)
        self.assertEqual(stale["candidates"],1)
        self.assertTrue(all(m["source_verified"] for m in stale["groups"][0]["members"]))
        self.assertFalse(stale["coverage"]["complete"])
        self.assertTrue(stale["coverage"]["stale"])
        self.assertFalse(audit._pending())
        self.build()
        ready=audit.page(masked=True)
        self.assertTrue(ready["coverage"]["complete"])
        self.assertEqual(ready["candidates"],0)

    def test_valid_out_of_order_marker_links_across_batches_stay_incremental(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text);self.write("B","192.0.2.11",text)
        self.build()
        for name,n in (("A",2),("B",3)):
            path=storage.root()/name/f"{name}_20261228_120000.txt"
            path.write_bytes(envelope.seal(text.replace("10.44.1.1",f"10.44.1.{n}").encode()))
            transition=storage._invalidate()
            if name=="A":first=transition
            else:second=transition
        audit.enqueue_folder("B",transition=second)
        audit.enqueue_folder("A",transition=first)
        with patch.object(audit,"_plan",side_effect=AssertionError("Out-of-order links are continuous")):
            self.assertEqual(self.build(limit=1)["state"],"building")
            self.assertFalse(audit.page(masked=True)["coverage"]["complete"])
            self.assertEqual(self.build(limit=1)["state"],"ready")
        ready=audit.page(masked=True)
        self.assertTrue(ready["coverage"]["complete"])
        self.assertEqual(ready["candidates"],0)

    def test_full_reconciliation_rechecks_nested_versions_despite_cached_folder_stamp(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text);self.write("B","192.0.2.11",text)
        folder=storage.root()/"A"
        nested=folder/"2026"/"Dec"/"28";nested.mkdir(parents=True)
        self.build()
        # A warm per-folder version list can miss an external nested write.
        storage.versions(folder)
        before=folder.stat().st_mtime_ns
        (nested/"A_20261228_120000.txt").write_bytes(envelope.seal(text.replace("10.44.1.1","10.44.1.2").encode()))
        self.assertEqual(folder.stat().st_mtime_ns,before)
        audit.mark_gap()
        self.build()
        result=audit.page(masked=True)
        self.assertTrue(result["coverage"]["complete"])
        self.assertEqual(result["candidates"],0)
        audit.enqueue_folder("A")
        self.build()
        self.assertEqual(audit.page(masked=True)["candidates"],0)
        self.assertTrue(audit.page(masked=True)["coverage"]["complete"])

    def test_oversized_source_advances_without_infinite_retry(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        a=self.write("A","192.0.2.10",text+"!"+("x"*10000))
        b=self.write("B","192.0.2.11",text)
        with patch.object(audit,"MAX_SOURCE_BYTES",b.stat().st_size+1):
            result=self.build()
        self.assertEqual(result["state"],"ready")
        self.assertEqual(result["scanned"],2)
        self.assertEqual(result["unavailable"],1)
        self.assertFalse(audit.page(masked=True)["coverage"]["complete"])

    def test_queue_corruption_and_cursor_invalidate_old_snapshot(self):
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        self.write("A","192.0.2.10",text);self.write("B","192.0.2.11",text)
        self.build()
        # A lost/externally acknowledged event must still make old cursor stale.
        audit.enqueue_folder("A");audit._ack(through=audit._watermark())
        self.assertFalse(audit.page(masked=True)["coverage"]["complete"])
        self.build()
        self.assertTrue(audit.page(masked=True)["coverage"]["complete"])
        queue,_=audit._queue_paths()
        queue.write_bytes(b"corrupt-journal")
        self.assertFalse(audit.page(masked=True)["coverage"]["complete"])
        self.build()
        self.assertTrue(audit.page(masked=True)["coverage"]["complete"])

    def test_two_distinct_up_ports_rank_before_larger_groups_across_pages(self):
        from infrastructure.devices.models import Device, PortReading
        # Ten larger groups would normally push the two-port pair to page two.
        for i in range(10):
            names=("Gi0/1","GigabitEthernet0/1","Vlan10") if i==0 else ("Vlan1","Vlan2","Vlan3")
            self.write(f"Other{i}",f"192.0.2.{100+i}","".join(
                f"interface {name}\n ip address 10.44.{i}.1 255.255.255.0\n!\n" for name in names))
        for i,name in enumerate(("Alias","CoreA","CoreB")):
            ip=f"192.0.2.{100+i*10}"
            if i:
                self.write(name,ip,"interface Gi0/1\n ip address 10.44.99.1 255.255.255.0\n")
            device=Device.objects.create(name=name,ip=ip,device_type="cisco_ios",created_at=self.now-timedelta(days=3))
            PortReading.objects.create(device=device,index=1,name="Gi0/1",admin="up",oper="up",polled_at=self.now)
        with patch.object(audit,"PORT_BATCH",7):
            self.assertTrue(self.build()["port_pending"])
            for _ in range(4):last=self.build()
            self.assertFalse(last["port_pending"])
        self.client.force_login(self.operator)
        result=self.response().json()
        first=result["groups"][0]
        self.assertEqual(first["address"],"10.44.99.1")
        self.assertEqual([m["port_status"]["state"] for m in first["members"]],["up","up"])
        generation=result["coverage"]["generation"]
        self.assertEqual(self.build()["generation"],generation)
        second=self.response(page=2,generation=generation).json()
        self.assertEqual(len({g["id"] for g in result["groups"]+second["groups"]}),11)
        # A saved status change alone must update rank and invalidate stale paging.
        PortReading.objects.filter(device__name="CoreB").update(admin="down")
        self.build()
        self.assertEqual(self.response(page=2,generation=generation).json()["state"],"changed")
        self.assertEqual(self.response(page=2).json()["groups"][0]["address"],first["address"])

    def test_up_ports_outside_initial_preview_move_to_front_of_group_and_detail(self):
        from infrastructure.devices.models import Device, PortReading
        ip="192.0.2.40"
        self.write("Core",ip,"".join(
            f"interface Vlan{i}\n ip address 10.44.1.1 255.255.255.0\n!\n" for i in range(12)))
        self.build()
        group=audit.page(masked=True)["groups"][0]
        names=[m["interface"] for m in audit.page(masked=True,group=group["id"],page=2)["members"]]
        device=Device.objects.create(name="Core",ip=ip,device_type="cisco_ios",created_at=self.now-timedelta(days=3))
        for i,name in enumerate(names):
            PortReading.objects.create(device=device,index=i+1,name=name,admin="up",oper="up",polled_at=self.now)
        with patch.object(storage,"read_text",side_effect=AssertionError("No backup rescan")):
            self.build()
        self.client.force_login(self.operator)
        preview=self.response().json()["groups"][0]["members"]
        detail=self.response(group=group["id"]).json()["members"]
        for members in (preview,detail):
            self.assertEqual([m["interface"] for m in members[:2]],names)
            self.assertEqual([m["port_status"]["state"] for m in members[:2]],["up","up"])

    def test_report_port_state_uses_only_recent_batched_saved_evidence(self):
        from infrastructure.devices.models import Device, PortReading, Replacement
        from infrastructure.snmp.models import DeviceSnmp
        from infrastructure.backups import duplicate_port_status
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from unittest.mock import patch
        cases=[
            ("A","GigabitEthernet0/0/1.10","Gi0/0/1.10","cisco_ios","up","up",True,1,"up"),
            ("B","Eth-Trunk100.10","Eth-Trunk100.10","huawei","up","lowerLayerDown",True,1,"down"),
            ("C","Vlan10","Vlan10","cisco_ios","down","up",True,1,"admin-down"),
            ("D","Vlanif10","Vlanif10","huawei","up","up",True,400,"unknown"),
            ("E","Vlan10","Vlan10","cisco_ios","up","up",False,1,"unknown"),
            ("F","GigabitEthernet0/0/2","Gi0/0/2","cisco_ios","up","up",True,1,"unknown"),
            ("G","GigabitEthernet0/0/3","Gi0/0/30","cisco_ios","up","up",True,1,"unknown"),
            ("H","Vlan10","Vlan10","cisco_ios","up","up",True,1,"unknown"),
        ]
        for i,(name,config,reported,vendor,admin,oper,enabled,age,_) in enumerate(cases):
            ip=f"192.0.2.{20+i}"
            self.write(name,ip,f"interface {config}\n ip address 10.44.1.1 255.255.255.0\n!\n")
            at=self.now-timedelta(minutes=age)
            d=Device.objects.create(name=name,ip=ip,device_type=vendor,created_at=self.now-timedelta(days=3),ports_polled_at=at)
            DeviceSnmp.objects.create(device=d,enabled=enabled,last_status="FAILED" if name=="H" else "OK",
                                      last_poll_at=self.now if name=="H" else at)
            PortReading.objects.create(device=d,index=1,name=reported,admin=admin,oper=oper,
                                       polled_at=at-timedelta(seconds=10))
            if name=="F":
                PortReading.objects.create(device=d,index=2,name=config,admin="down",oper="down",polled_at=at)
        self.build()
        self.client.force_login(self.operator)
        result=self.response().json()
        group=result["groups"][0]
        detail=self.response(group=group["id"],generation=result["coverage"]["generation"]).json()
        status={m["device"]:m["port_status"] for m in detail["members"]}
        self.assertEqual({k:v["state"] for k,v in status.items()},{c[0]:c[-1] for c in cases})
        self.assertEqual(status["A"]["read_at"],(self.now-timedelta(minutes=1)).isoformat())
        self.assertEqual(status["D"]["reason"],"SNMP reading is stale")
        self.assertEqual(status["E"]["reason"],"SNMP disabled")
        self.assertEqual(status["F"]["reason"],"Ambiguous interface name")
        self.assertEqual(status["G"]["reason"],"No matching SNMP interface")
        self.assertEqual(status["H"]["reason"],"Newer SNMP poll failed")
        # One bounded batched annotation, independent of number of candidate rows.
        raw=audit.page(masked=True,group=group["id"])
        with CaptureQueriesContext(connection) as queries, patch.object(storage,"read_text",side_effect=AssertionError("No config reads")):
            duplicate_port_status.annotate(raw)
        self.assertLessEqual(len(queries),4)
        # A newer replacement invalidates the correlation to the saved backup.
        d=Device.objects.get(name="A")
        Replacement.objects.create(device=d,ip=d.ip,previous="old",current="new",detected_at=self.now)
        self.assertIn("replacement",next(m for m in self.response(group=group["id"]).json()["members"] if m["device"]=="A")["port_status"]["reason"])

    def test_device_links_use_verified_current_inventory_not_snmp_or_old_identity(self):
        from infrastructure.devices.models import Device, Replacement
        from infrastructure.snmp.models import DeviceSnmp
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from infrastructure.backups import duplicate_port_status
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        backup_at=timezone.make_aware(datetime(2026,12,27,10))
        for i,name in enumerate(("Renamed","Disabled","Removed","Recreated","Replaced","ChangedSource"),20):
            self.write(name,f"192.0.2.{i}",text)
        devices={}
        for i,name in enumerate(("Renamed","Disabled","Removed","Recreated","Replaced","ChangedSource"),20):
            if name=="Removed":continue
            d=Device.objects.create(name="Current name" if name=="Renamed" else name,
                      ip=f"192.0.2.{i}",device_type="cisco_ios",
                      created_at=backup_at+timedelta(days=1 if name=="Recreated" else -1))
            devices[name]=d
        DeviceSnmp.objects.create(device=devices["Disabled"],enabled=False)
        Replacement.objects.create(device=devices["Replaced"],ip=devices["Replaced"].ip,
                                   previous="old",current="new",detected_at=backup_at+timedelta(hours=1))
        self.build()
        self.client.force_login(self.operator)
        group=self.response().json()["groups"][0]
        raw=audit.page(masked=True,group=group["id"])
        changed=next(m for m in raw["members"] if m["device"]=="ChangedSource")
        changed["source_verified"]=False
        with CaptureQueriesContext(connection) as queries,patch.object(storage,"read_text",side_effect=AssertionError("No raw backup read")):
            duplicate_port_status.annotate(raw)
        self.assertLessEqual(len(queries),4)
        ids={m["device"]:m["device_id"] for m in raw["members"]}
        self.assertEqual(ids,{"Renamed":devices["Renamed"].id,"Disabled":devices["Disabled"].id,
                              "Removed":None,"Recreated":None,"Replaced":None,"ChangedSource":None})
        detail=self.response(group=group["id"]).json()
        member=next(m for m in detail["members"] if m["device"]=="Renamed")
        self.assertEqual(member["device_id"],devices["Renamed"].id)
        self.assertEqual(self.client.get(f"/devices/{member['device_id']}",secure=True).status_code,200)
        self.assertEqual(self.client.get(f"/api/devices/{member['device_id']}",secure=True).json()["name"],"Current name")
        self.client.force_login(self.viewer)
        self.assertEqual(self.response().status_code,403)

    def test_unverified_source_or_lookup_failure_does_not_hide_candidates(self):
        from infrastructure.backups import duplicate_port_status
        from django.db import DatabaseError
        payload={"groups":[{"members":[{"device_ip":"192.0.2.1","interface":"Gi0/1","source_verified":False}]}]}
        with patch.object(duplicate_port_status,"_annotate",side_effect=DatabaseError):
            result=duplicate_port_status.annotate(payload)
        self.assertEqual(result["groups"][0]["members"][0]["port_status"]["state"],"unknown")
        self.assertIsNone(result["groups"][0]["members"][0]["device_id"])

class DuplicateAuditPublicationRaceTests(TransactionTestCase):
    def test_independent_publisher_transaction_replays_after_commit_without_callback(self):
        self._race(False)

    def test_failed_precommit_enqueue_gap_waits_for_publisher_without_callback(self):
        self._race(True)

    def _race(self,fail_queue):
        from threading import Event,Thread
        from django.db import connections,transaction
        from infrastructure.backups import recovery
        text="interface Vlan10\n ip address 10.44.1.1 255.255.255.0\n"
        with TemporaryDirectory() as tmp,self.settings(BACKUP_DIR=Path(tmp)/"backups",FERNET_KEY_FILE=Path(tmp)/"key"):
            folder=storage.root()/"B";folder.mkdir(parents=True)
            path=folder/"B_20261228_090000.txt";path.write_bytes(envelope.seal(text.encode()))
            BackupLog.objects.create(name="B",ip="192.0.2.11",status="SUCCESS")
            storage._changed(path)
            published=Event();commit=Event();failures=[]
            def writer():
                try:
                    with transaction.atomic(),recovery.folder_lock("A"):
                        BackupLog.objects.create(name="A",ip="192.0.2.10",status="SUCCESS")
                        staged=storage.stage_backup("A",text)
                        if fail_queue:
                            with patch.object(audit,"_queue",side_effect=OSError("journal unavailable")):
                                storage.publish_staged(staged)
                        else:storage.publish_staged(staged)
                        published.set()
                        if not commit.wait(15):raise RuntimeError("audit blocked on publication lock")
                    # Intentionally no on_commit callback, simulating crash immediately after commit.
                except BaseException as exc:failures.append(exc);published.set()
                finally:connections.close_all()
            thread=Thread(target=writer);thread.start()
            try:
                self.assertTrue(published.wait(10))
                self.assertFalse(failures)
                initial=audit.maintain(force=True,limit=100,seconds=10)
                self.assertEqual(initial["state"],"building")
                if fail_queue:
                    self.assertEqual(audit.page(masked=True)["state"],"unavailable")
                else:
                    self.assertEqual(audit.page(masked=True)["candidates"],0)
                    self.assertFalse(audit.page(masked=True)["coverage"]["complete"])
                # Independent PostgreSQL connection sees writer lock; no wait,
                # no acknowledgement of the precommit publication event.
                result=audit.maintain(force=True,limit=100,seconds=10)
                self.assertEqual(result["state"],"building")
                self.assertTrue(thread.is_alive())
                self.assertTrue(audit._pending())
            finally:
                commit.set();thread.join(15)
            self.assertFalse(thread.is_alive())
            self.assertFalse(failures)
            result=audit.maintain(force=True,limit=100,seconds=10)
            self.assertEqual(result["state"],"ready")
            page=audit.page(masked=True)
            self.assertTrue(page["coverage"]["complete"])
            self.assertEqual(page["candidates"],1)
            self.assertEqual(page["groups"][0]["member_count"],2)
