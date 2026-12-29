"""Bounded resumable latest-saved-backup duplicate analysis.

SQLite holds authenticated ciphertext and blind HMAC equality keys only.
Two catalogue files allow a stable published snapshot while a later one builds.
No browser request walks inventory or parses configuration. No device polling.
"""
import fcntl
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import sqlite3
import time

from domain.backups import ip_duplicates
from infrastructure.backups import envelope, ip_candidate_index as idx, ip_suggestions, repositories as storage

MAX_OWNERS=50_000
MAX_FOLDERS=100_000
MAX_ALIASES=64
MAX_ASSIGNMENTS=2_000_000
MAX_DB_BYTES=2*1024*1024*1024
MAX_QUEUE_BYTES=128*1024*1024  # bounded derivative; overflow triggers full reconciliation
MAX_SOURCE_BYTES=16*1024*1024
AUTO_FILES=200
AUTO_SECONDS=5
MAX_AGE=24*3600
PORT_BATCH=200
PAGE_SIZES=(10,25,50)
PAGE_HASH_BYTES=8*1024*1024
VERSION=2


def _paths():
    root=storage.root()
    base=root.parent/("."+root.name+"-duplicate-audit")
    return base.with_suffix(".ready.sqlite3"),base.with_suffix(".build.sqlite3"),base.with_suffix(".lock")


def _queue_paths():
    ready,_,_=_paths()
    return ready.with_suffix(".events.sqlite3"),ready.with_suffix(".gap")


def _gap():
    try:return idx._stat(_queue_paths()[1])
    except (OSError,ValueError):return None


def mark_gap():
    """Signal uncertain ownership/queue coverage without blocking backup writes."""
    try:
        path=_queue_paths()[1]
        fd=os.open(path,os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(os.urandom(16));f.flush();os.fsync(f.fileno())
    except (OSError,ValueError,TypeError):
        # Existing repository generation marker also changes for file events.
        # The periodic full verification remains the fallback for manual edits.
        pass


def _queue(write=False):
    path,_=_queue_paths()
    db=_connect(path,write,timeout=.025)
    try:
        if write:
            db.execute("PRAGMA max_page_count="+str(MAX_QUEUE_BYTES//4096))
            db.execute("CREATE TABLE IF NOT EXISTS event (id INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB NOT NULL, replay INTEGER NOT NULL)")
        return db
    except BaseException:
        db.close();raise


def enqueue_folder(folder,replay=False,transition=None):
    """Only ciphertext in the durable queue; events are replayable and idempotent."""
    try:
        if not isinstance(folder,str) or not folder or Path(folder).name!=folder or folder in (".",".."):
            raise ValueError("Invalid folder")
        raw=_seal(["owner-folder",str(storage.root()),folder,bool(replay),transition])
        if len(raw)>16384:raise ValueError("Event exceeds budget")
        db=_queue(True)
        try:
            with db:db.execute("INSERT INTO event(payload,replay) VALUES (?,?)",(raw,int(replay)))
        finally:db.close()
    except Exception:
        mark_gap()


def _pending(limit=1):
    path,_=_queue_paths()
    if not path.exists():return []
    db=_queue()
    try:return db.execute("SELECT id,payload,replay FROM event ORDER BY id LIMIT ?",(limit,)).fetchall()
    finally:db.close()


def _watermark():
    path,_=_queue_paths()
    if not path.exists():return 0
    db=_queue()
    try:
        row=db.execute("SELECT seq FROM sqlite_sequence WHERE name='event'").fetchone()
        return row[0] if row else 0
    finally:db.close()


def _ack(ids=None,through=None):
    path,_=_queue_paths()
    if not path.exists():return
    db=_queue(True)
    try:
        with db:
            if through is not None:
                # A snapshot can be published before its PostgreSQL ownership
                # transaction commits. Such events must replay through the
                # publisher lock even if they predate the full-scan watermark.
                db.execute("DELETE FROM event WHERE id<=? AND replay=0",(through,))
            else:db.executemany("DELETE FROM event WHERE id=?",[(n,) for n in ids])
    finally:db.close()


def _events_needing_reconcile(cursor=None):
    """A broken journal must not turn into a false 'complete' report."""
    try:return bool(_pending()) or (cursor is not None and cursor!=_watermark())
    except (OSError,ValueError,sqlite3.DatabaseError):return True


def _sqlite_busy(exc):
    return isinstance(exc,sqlite3.DatabaseError) and (getattr(exc,"sqlite_errorcode",0)&255) in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED)


def _queue_corrupt(exc):
    return isinstance(exc,sqlite3.DatabaseError) and (getattr(exc,"sqlite_errorcode",0)&255) in (sqlite3.SQLITE_CORRUPT,sqlite3.SQLITE_NOTADB)


def _quarantine_queue():
    """A corrupt derivative may be discarded only after forcing a full reconciliation."""
    path,_=_queue_paths()
    mark_gap()
    try:
        # Keep at most one quarantined derivative; never touch source backups.
        os.replace(path,path.with_suffix(".corrupt"))
    except FileNotFoundError:pass


def _seal(obj):
    return envelope.seal_duplicate_audit(json.dumps(obj,separators=(",",":"),ensure_ascii=True).encode())


def _open(raw):
    return json.loads(envelope.open_duplicate_audit(raw))


def _identity():
    return [str(storage.root()),idx.PARSER_REVISION,idx._key_generation(),VERSION,
            hashlib.sha256(Path(ip_duplicates.__file__).read_bytes()).hexdigest()]


def _blind(key,*parts):
    return hmac.new(key,json.dumps(parts,separators=(",",":"),ensure_ascii=True).encode(),hashlib.sha256).digest()


def _connect(path,write=False,timeout=.1):
    if path.is_symlink():raise ValueError("Invalid audit catalogue")
    if write:
        fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);os.close(fd)
        db=sqlite3.connect(path,timeout=timeout)
        db.execute("PRAGMA max_page_count="+str(MAX_DB_BYTES//4096))
    else:
        db=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=timeout)
    db.row_factory=sqlite3.Row
    return db


def _schema(db):
    db.execute("PRAGMA page_size=4096")
    db.execute("PRAGMA max_page_count="+str(MAX_DB_BYTES//4096))
    db.executescript("""
    CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL);
    CREATE TABLE plan (ordinal INTEGER PRIMARY KEY, payload BLOB NOT NULL, done INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE source (owner BLOB PRIMARY KEY, payload BLOB NOT NULL);
    CREATE TABLE folder (name BLOB PRIMARY KEY, owner BLOB, payload BLOB NOT NULL);
    CREATE INDEX folder_owner ON folder(owner);
    CREATE TABLE marker_link (before BLOB PRIMARY KEY, payload BLOB NOT NULL);
    CREATE TABLE owner_stat (owner BLOB PRIMARY KEY, unavailable INTEGER NOT NULL,
        unknown_vrf INTEGER NOT NULL, assignments INTEGER NOT NULL);
    CREATE TABLE member (group_key BLOB NOT NULL, owner BLOB NOT NULL, iface BLOB NOT NULL,
        payload BLOB NOT NULL, PRIMARY KEY(group_key,owner,iface));
    CREATE INDEX member_owner ON member(owner);
    CREATE TABLE candidate (group_key BLOB PRIMARY KEY, members INTEGER NOT NULL, payload BLOB NOT NULL);
    CREATE INDEX candidate_rank ON candidate(members DESC,group_key);
    """)


def _meta(db,allow_legacy=False):
    rec=db.execute("SELECT payload FROM meta WHERE id=1").fetchone()
    if rec is None:raise ValueError("Missing audit generation")
    value=_open(rec["payload"])
    identity=_identity()
    if value.get("identity")!=identity:
        legacy=identity[:3]+[1]+identity[4:]
        if not allow_legacy or value.get("identity")!=legacy:raise ValueError("Audit generation is stale")
    return value


def _putmeta(db,meta):
    db.execute("INSERT INTO meta(id,payload) VALUES (1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",(_seal(meta),))


def _owner_lookup(names):
    """Current ownership uses the existing exact same conservative history semantics."""
    import ipaddress
    from django.db.models import Count,Max
    from infrastructure.backups.models import BackupLog,Status
    good=BackupLog.objects.filter(status__in=(Status.SUCCESS,Status.UNCHANGED)).order_by()
    owners={}
    for offset in range(0,len(names),1000):
        rows=good.filter(name__in=names[offset:offset+1000]).values("name").annotate(owner_count=Count("ip",distinct=True),owner=Max("ip")).filter(owner_count=1).values_list("name","owner")
        for name,ip in rows.iterator(chunk_size=1000):
            try:owners[name]=str(ipaddress.ip_address(ip))
            except (ValueError,TypeError):continue
    return owners


def _folder_set(db,key,name,owner):
    token=_blind(key,name)
    db.execute("INSERT INTO folder(name,owner,payload) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET owner=excluded.owner,payload=excluded.payload",
               (token,_blind(key,owner) if owner is not None else None,_seal([name,owner])))


def _folder_value(rec,key):
    name,owner=_open(rec["payload"])
    if rec["name"]!=_blind(key,name) or rec["owner"]!=(_blind(key,owner) if owner is not None else None):
        raise ValueError("Invalid folder identity")
    return name,owner


def _plan():
    """Only stable owner identities, never guess aliases or ambiguous history."""
    folders=sorted(storage.device_folders(strict=True),key=lambda x:x[0].name)
    truncated=len(folders)>MAX_FOLDERS
    folders=folders[:MAX_FOLDERS]
    names=[folder.name for folder,_ in folders]
    owners=_owner_lookup(names)
    groups={};unknown=0
    for folder,_ in folders:
        owner=owners.get(folder.name)
        if not owner:
            unknown+=1;continue
        if owner not in groups and len(groups)>=MAX_OWNERS:
            truncated=True;owners.pop(folder.name,None);unknown+=1;continue
        group=groups.setdefault(owner,[])
        if len(group)>=MAX_ALIASES:
            truncated=True
            # Do not choose latest from an incompletely enumerated alias set.
            group[:]=[None];continue
        if group==[None]:continue
        group.append(folder.name)
    return sorted(groups.items()),unknown,truncated,[(name,owners.get(name)) for name in names]


class _PublicationBusy(Exception):pass


def _start(build,known_gap=None):
    # Capture marker before enumerating. A change mid-pass will mark the result stale.
    marker=ip_suggestions._generation(storage)
    gap=_gap()
    try:watermark=_watermark()
    except (OSError,ValueError,sqlite3.DatabaseError) as exc:
        if not _queue_corrupt(exc):raise
        _quarantine_queue();gap=_gap();watermark=0
    if gap is not None and gap!=known_gap:
        from infrastructure.backups.recovery import publication_in_progress
        # A failed pre-commit enqueue leaves a gap rather than a replay row.
        # Query actual publisher locks after capturing that gap and before the
        # plan. Any later failed append changes the marker and stays stale.
        if publication_in_progress():raise _PublicationBusy()
    plan,unknown,truncated,folders=_plan()
    build.unlink(missing_ok=True)
    Path(str(build)+"-journal").unlink(missing_ok=True)
    db=_connect(build,True)
    try:
        _schema(db)
        with db:
            meta={"identity":_identity(),"generation":os.urandom(12).hex(),"marker":marker,
                  "started":time.time(),"completed":None,"full_completed":None,"gap":gap,"watermark":watermark,"event_cursor":watermark,"folders":len(folders),"total":len(plan),"scanned":0,
                  "unverified_folders":unknown,"unavailable":0,"unknown_vrf":0,"assignments":0,
                  "capacity":truncated,"reused":0}
            _putmeta(db,meta)
            key=envelope.duplicate_audit_key()
            for name,owner in folders:_folder_set(db,key,name,owner)
            db.executemany("INSERT INTO plan(ordinal,payload) VALUES (?,?)",
                           ((i,_seal([owner,folders])) for i,(owner,folders) in enumerate(plan)))
    finally:db.close()
    return meta


def _latest(folders):
    newest=None
    for name in folders:
        if name is None:raise ValueError("Alias coverage exceeds budget")
        if (storage.root()/name).is_symlink():raise ValueError("Unverified alias")
        folder=storage.folder_of(name)
        if folder.name!=name:raise ValueError("Unverified alias")
        # Reconciliation of an affected owner must not reuse a stale in-process
        # version cache after an out-of-band change in a nested date folder.
        versions=storage._walk_versions(folder,strict=True)
        if not versions:continue  # a verified empty alias cannot outrank a saved version
        path=versions[-1]
        info=storage.file_info(path,folder)
        order=(info["time"],name,info["file"])
        if newest is None or order>newest[0]:
            newest=order,name,path,info
    if newest is None:raise ValueError("No saved backup")
    return newest[1:]


def _verified_source(meta):
    path=storage.resolve(meta["device"],meta["file"])
    ident=idx._identity(path)
    if ident!=meta["source_identity"] or idx._digest(path)!=meta["source_sha256"] or idx._identity(path)!=ident:
        raise ValueError("Saved source changed")
    return path


def _old_data(old,key,owner,source):
    if old is None:return None
    rec=old.execute("SELECT payload FROM source WHERE owner=?",(owner,)).fetchone()
    if rec is None:return None
    data=_open(rec["payload"])
    if data!=source:return None
    rows=[]
    for row in old.execute("SELECT group_key,iface,payload FROM member WHERE owner=?",(owner,)):
        item=_open(row["payload"])
        if row["group_key"]!=_blind(key,item["address"],item["vrf"]) or row["iface"]!=_blind(key,item["interface"]):
            raise ValueError("Invalid assignment catalogue key")
        rows.append(item)
    return rows


def _insert(db,key,owner,source,rows):
    db.execute("INSERT INTO source VALUES (?,?)",(owner,_seal(source)))
    for item in rows:
        group=_blind(key,item["address"],item["vrf"]);iface=_blind(key,item["interface"])
        cur=db.execute("INSERT OR IGNORE INTO member VALUES (?,?,?,?)",(group,owner,iface,_seal(item)))
        if cur.rowcount:
            db.execute("INSERT INTO candidate VALUES (?,1,?) ON CONFLICT(group_key) DO UPDATE SET members=members+1",
                       (group,_seal([item["address"],item["vrf"]])))


def _read_plan_item(owner_text,prepared,key,old,keep_existing=False):
    owner=_blind(key,owner_text)
    device,path,info,ident=prepared
    digest=idx._digest(path)
    if idx._identity(path)!=ident:raise ValueError("Saved source changed")
    source={"device":device,"file":info["file"],"time":info["time"],"source_identity":ident,"source_sha256":digest,
            "owner":owner_text}
    # Prior cached source payload includes unknown-VRF count; compare only verified identity.
    if old is not None:
        prior=old.execute("SELECT payload FROM source WHERE owner=?",(owner,)).fetchone()
        if prior is not None:
            data=_open(prior["payload"])
            if all(data.get(k)==v for k,v in source.items()):
                source["unknown_vrf"]=data.get("unknown_vrf",0)
                if keep_existing and old.execute("SELECT 1 FROM owner_stat WHERE owner=? AND unavailable=0",(owner,)).fetchone():
                    return owner,source,[],True,ident["stat"][2]
                reused=_old_data(old,key,owner,source)
                if reused is not None:return owner,source,reused,True,ident["stat"][2]
    text=storage.read_text(path)
    if idx._identity(path)!=ident or idx._digest(path)!=digest:raise ValueError("Saved source changed")
    rows,unknown=ip_duplicates.assignments(text)
    source["unknown_vrf"]=unknown
    return owner,source,rows,False,ident["stat"][2]


class _Budget(Exception):pass


def _owner_aliases(db,key,owner,name,new_owner):
    token=_blind(key,owner)
    names=[]
    for rec in db.execute("SELECT name,owner,payload FROM folder WHERE owner=? LIMIT ?",(token,MAX_ALIASES+2)):
        existing,verified_owner=_folder_value(rec,key)
        if verified_owner!=owner:raise ValueError("Invalid owner alias")
        if existing!=name:names.append(existing)
    if owner==new_owner:names.append(name)
    if len(names)>MAX_ALIASES:return [None]
    return names


def _prepare_owner(db,key,owner,aliases,remaining,processed):
    """Read/verify outside the write transaction; no partial owner contribution."""
    token=_blind(key,owner)
    if not aliases:return (token,None,[],False,0,False)
    cost=0
    try:
        device,path,info=_latest(aliases);ident=idx._identity(path)
        cost=ident["stat"][2]
        if cost>remaining:
            if processed or cost<=MAX_SOURCE_BYTES:raise _Budget()
            return (token,None,None,False,0,True)
        _,source,rows,reused,cost=_read_plan_item(owner,(device,path,info,ident),key,db,keep_existing=True)
        return token,source,rows,reused,cost,True
    except _Budget:raise
    except Exception:
        return token,None,None,False,cost,True


def _remove_owner(db,owner):
    groups=db.execute("SELECT group_key,COUNT(*) AS n FROM member WHERE owner=? GROUP BY group_key",(owner,)).fetchall()
    db.execute("DELETE FROM member WHERE owner=?",(owner,))
    for rec in groups:
        db.execute("UPDATE candidate SET members=members-? WHERE group_key=?",(rec["n"],rec["group_key"]))
        db.execute("DELETE FROM candidate WHERE group_key=? AND members<=0",(rec["group_key"],))
    db.execute("DELETE FROM source WHERE owner=?",(owner,))
    db.execute("DELETE FROM owner_stat WHERE owner=?",(owner,))


def _replace_owner(db,key,meta,prepared):
    token,source,rows,reused,_,exists=prepared
    old=db.execute("SELECT * FROM owner_stat WHERE owner=?",(token,)).fetchone()
    if reused and old is not None and not old["unavailable"]:
        # Identical authenticated source: leave its encrypted rows, group keys,
        # membership counts and source metadata untouched.
        return
    if old:
        meta["assignments"]-=old["assignments"]
        meta["unknown_vrf"]-=old["unknown_vrf"]
        meta["unavailable"]-=old["unavailable"]
        meta["total"]-=1
    _remove_owner(db,token)
    if not exists:return
    over=(meta["total"]>=MAX_OWNERS or
          (rows is not None and meta["assignments"]+len(rows)>MAX_ASSIGNMENTS) or
          db.execute("PRAGMA page_count").fetchone()[0]*4096>MAX_DB_BYTES-64*1024*1024)
    if over:meta["capacity"]=True
    unavailable=int(rows is None or over)
    assignments=0 if unavailable else len(rows)
    unknown=0 if unavailable else source["unknown_vrf"]
    if not unavailable:_insert(db,key,token,source,rows)
    db.execute("INSERT INTO owner_stat VALUES (?,?,?,?)",(token,unavailable,unknown,assignments))
    meta["total"]+=1;meta["assignments"]+=assignments;meta["unknown_vrf"]+=unknown;meta["unavailable"]+=unavailable



def _valid_generation(marker):
    return marker is None or (isinstance(marker,list) and len(marker)==5 and all(type(n) is int for n in marker))


def _event_data(event):
    kind,root,name,replay,transition=_open(event["payload"])
    if (kind!="owner-folder" or root!=str(storage.root()) or not isinstance(name,str)
            or not name or Path(name).name!=name or name in (".","..") or type(replay) is not bool or int(replay)!=event["replay"]):
        raise ValueError("Invalid catalogue event")
    if transition is not None:
        if not isinstance(transition,list) or len(transition)!=2:
            raise ValueError("Invalid marker link")
        before,after=transition
        if not _valid_generation(before) or not _valid_generation(after) or after is None or before==after:
            raise ValueError("Invalid marker link")
    return name,transition


def _record_marker_links(db,key,events):
    for _,transition in events:
        if transition is None:continue
        before,after=transition
        token=_blind(key,"marker-link",before)
        existing=db.execute("SELECT payload FROM marker_link WHERE before=?",(token,)).fetchone()
        if existing is not None:
            if _open(existing["payload"])!=transition:raise ValueError("Conflicting marker links")
        else:db.execute("INSERT INTO marker_link VALUES (?,?)",(token,_seal(transition)))


def _advance_marker(db,key,meta):
    # Follow only committed authenticated links, never absorb the live marker
    # merely because some unrelated journal entry was successfully processed.
    # A bounded disconnected chain stays stale and falls back to a full pass.
    for _ in range(1000):
        token=_blind(key,"marker-link",meta["marker"])
        row=db.execute("SELECT payload FROM marker_link WHERE before=?",(token,)).fetchone()
        if row is None:break
        before,after=_open(row["payload"])
        if before!=meta["marker"] or not _valid_generation(after) or after is None or before==after:
            raise ValueError("Invalid committed marker link")
        meta["marker"]=after
        db.execute("DELETE FROM marker_link WHERE before=?",(token,))
    if meta["marker"]==ip_suggestions._generation(storage):
        # Replayed older links precede a baseline or already committed marker.
        db.execute("DELETE FROM marker_link")


def _apply_delta(ready,events,seconds):
    """Replay folder events, atomically updating only the affected verified owners."""
    db=_connect(ready,True)
    try:
        meta=_meta(db);key=envelope.duplicate_audit_key()
        deadline=time.monotonic()+seconds;used=0;acked=[]
        # Coalesce repeated events in this bounded batch; acknowledge exact ids,
        # never a new event appended while a source is being read.
        by_name={}
        for event in events:
            name,transition=_event_data(event)
            by_name.setdefault(name,[]).append((event["id"],transition))
        changed=0
        for n,(name,processed_events) in enumerate(by_name.items()):
            event_ids=[event_id for event_id,_ in processed_events]
            if n and (time.monotonic()>=deadline or used>=MAX_SOURCE_BYTES):break
            rec=db.execute("SELECT name,owner,payload FROM folder WHERE name=?",(_blind(key,name),)).fetchone()
            old_owner=_folder_value(rec,key)[1] if rec else None
            folder=storage.root()/name
            # Do not follow a symlink or choose a folder that disappeared.
            from infrastructure.backups.recovery import try_folder_read
            with try_folder_read(name) as acquired:
                if not acquired:continue  # keep this event durable until publisher commits/rolls back
                exists=folder.is_dir() and not folder.is_symlink()
                new_owner=_owner_lookup([name]).get(name) if exists else None
            if rec is None and exists and meta["folders"]>=MAX_FOLDERS:
                with db:
                    meta["capacity"]=True
                    meta["event_cursor"]=max(meta["event_cursor"],max(event_ids))
                    _record_marker_links(db,key,processed_events);_advance_marker(db,key,meta)
                    meta["generation"]=os.urandom(12).hex()
                    _putmeta(db,meta)
                acked.extend(event_ids)
                continue
            prepared=[];cost=0
            for owner in sorted({x for x in (old_owner,new_owner) if x is not None}):
                aliases=_owner_aliases(db,key,owner,name,new_owner)
                try:
                    item=_prepare_owner(db,key,owner,aliases,MAX_SOURCE_BYTES-used-cost,bool(acked or cost))
                except _Budget:
                    prepared=None;break
                prepared.append(item);cost+=item[4]
            if prepared is None:
                # A single event can affect two owner identities. Both sources
                # fit the hard per-source limit in normal operation; if not,
                # move to a complete reconciliation that cannot starve this row.
                if not acked:raise ValueError("Owner event exceeds batch budget")
                break
            if meta["identity"]!=_identity():raise ValueError("Audit key changed")
            with db:
                db.execute("DELETE FROM folder WHERE name=?",(_blind(key,name),))
                if exists:_folder_set(db,key,name,new_owner)
                meta["folders"]+=int(exists)-int(rec is not None)
                meta["unverified_folders"]+=int(exists and new_owner is None)-int(rec is not None and old_owner is None)
                for item in prepared:
                    _replace_owner(db,key,meta,item)
                    changed+=int(not item[3])
                meta["generation"]=os.urandom(12).hex()
                meta["scanned"]=meta["total"]
                # This is a consistent committed incremental snapshot.
                # Keep stale/provisional until all observed journal rows are acked.
                _record_marker_links(db,key,processed_events);_advance_marker(db,key,meta)
                meta["event_cursor"]=max(meta["event_cursor"],max(event_ids))
                meta["completed"]=time.time()
                meta["reused"]=max(0,meta["total"]-changed)
                if meta["identity"]!=_identity():raise ValueError("Audit key changed")
                _putmeta(db,meta)
            used+=cost;acked.extend(event_ids)
        # Ack only after publication. Crash/replay preserves source/group counts.
        if acked:_ack(ids=acked)
        pending=(_events_needing_reconcile(meta["event_cursor"]) or meta["marker"]!=ip_suggestions._generation(storage) or meta["gap"]!=_gap())
        return {**meta,"state":"building" if pending else "ready","pending":pending,"changed":changed}
    finally:db.close()


def _port_priorities(db,meta):
    """Refresh one bounded batch of duplicate interfaces under the worker lock."""
    from infrastructure.backups import duplicate_port_status
    if "port_cursor" not in meta:
        # Optional derived index, also added to already published catalogues.
        db.executescript("""
            CREATE INDEX IF NOT EXISTS duplicate_groups ON candidate(group_key) WHERE members>1;
            CREATE TABLE IF NOT EXISTS up_port (member_id INTEGER PRIMARY KEY, group_key BLOB, port BLOB);
            CREATE INDEX IF NOT EXISTS up_group ON up_port(group_key,port);
            CREATE TRIGGER IF NOT EXISTS clear_up_port AFTER DELETE ON member
            BEGIN DELETE FROM up_port WHERE member_id=OLD.rowid; END;
        """)
    cursor=[bytes.fromhex(x) for x in meta.get("port_cursor") or ("","","")]
    # Limit the group lookup too. Each duplicate group has at least one row,
    # except that the cursor may have exhausted its own group.
    records=db.execute("""
        SELECT m.rowid AS member_id,m.group_key,m.owner,m.iface,m.payload,s.payload AS source
        FROM member m JOIN source s ON s.owner=m.owner
        WHERE m.group_key IN (
            SELECT group_key FROM candidate INDEXED BY duplicate_groups
            WHERE members>1 AND group_key>=? ORDER BY group_key LIMIT ?
        ) AND (m.group_key,m.owner,m.iface)>(?,?,?)
        ORDER BY m.group_key,m.owner,m.iface LIMIT ?
    """,(cursor[0],PORT_BATCH+2,*cursor,PORT_BATCH+1)).fetchall()
    batch=records[:PORT_BATCH]
    if not batch and meta.get("port_cursor")==[]:return
    key=envelope.duplicate_audit_key()
    members=[]
    for rec in batch:
        item=_open(rec["payload"]);source=_open(rec["source"])
        if (rec["group_key"]!=_blind(key,item["address"],item["vrf"]) or
                rec["iface"]!=_blind(key,item["interface"]) or rec["owner"]!=_blind(key,source["owner"])):
            raise ValueError("Invalid duplicate port evidence")
        members.append({"device_ip":source["owner"],"time":source["time"],"interface":item["interface"]})
    readings=duplicate_port_status.up_readings(members)
    next_cursor=[batch[-1][k].hex() for k in ("group_key","owner","iface")] if len(records)>PORT_BATCH else []
    before=db.total_changes
    with db:
        for rec,reading in zip(batch,readings):
            if reading is None:
                db.execute("DELETE FROM up_port WHERE member_id=?",(rec["member_id"],))
            else:
                port=_blind(key,"reading",rec["group_key"].hex(),reading)
                db.execute("""INSERT INTO up_port VALUES (?,?,?) ON CONFLICT(member_id)
                              DO UPDATE SET port=excluded.port WHERE port!=excluded.port""",
                           (rec["member_id"],rec["group_key"],port))
        if db.total_changes!=before:
            meta["generation"]=os.urandom(12).hex()
        elif meta.get("port_cursor")==next_cursor:
            return
        meta["port_cursor"]=next_cursor
        _putmeta(db,meta)


def _ranked(ready,result):
    # Port data is optional. Its failure must never invalidate a published audit.
    try:
        db=_connect(ready,True)
        try:
            meta=_meta(db)
            _port_priorities(db,meta)
            return {**result,"generation":meta["generation"],"port_pending":bool(meta["port_cursor"])}
        finally:db.close()
    except Exception:
        logging.getLogger(__name__).warning("Could not refresh duplicate port order",exc_info=True)
        return result


def maintain(*,limit=AUTO_FILES,seconds=AUTO_SECONDS,force=False,reset=False):
    ready,build,lock=_paths()
    ready.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"rb") as lockfile:
        try:fcntl.flock(lockfile,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return {"state":"busy"}
        old=None;db=None;previous=None
        try:
            if ready.is_file():
                try:
                    old=_connect(ready);previous=_meta(old,allow_legacy=True)
                    legacy=previous["identity"]!=_identity()
                    age=time.time()-previous.get("full_completed",previous["completed"])
                    marker_changed=previous["marker"]!=ip_suggestions._generation(storage)
                    try:events=_pending(limit)
                    except (OSError,ValueError,sqlite3.DatabaseError) as exc:
                        if not _queue_corrupt(exc):return {"state":"busy"}
                        _quarantine_queue();events=[]
                    reconcile=(legacy or previous.get("gap")!=_gap() or age>=MAX_AGE
                               or ((marker_changed or previous.get("event_cursor")!=_watermark()) and not events))
                    if not build.exists() and not reset and not reconcile:
                        if not events:return _ranked(ready,{**previous,"state":"ready"})
                        old.close();old=None
                        try:return _ranked(ready,_apply_delta(ready,events,seconds))
                        except (ValueError,KeyError,sqlite3.DatabaseError,OSError) as exc:
                            if _sqlite_busy(exc):return {"state":"busy"}
                            mark_gap()
                            old=_connect(ready)
                except (OSError,ValueError,sqlite3.DatabaseError,TypeError,KeyError):
                    if old:old.close()
                    old=None
            if reset or not build.exists():
                try:_start(build,known_gap=previous.get("gap") if previous else None)
                except _PublicationBusy:return {"state":"building"}
            try:
                db=_connect(build,True);meta=_meta(db)
            except (OSError,ValueError,sqlite3.DatabaseError,KeyError):
                if db:db.close();db=None
                try:_start(build,known_gap=previous.get("gap") if previous else None)
                except _PublicationBusy:return {"state":"building"}
                db=_connect(build,True);meta=_meta(db)
            key=envelope.duplicate_audit_key()
            batch=db.execute("SELECT ordinal,payload FROM plan WHERE done=0 ORDER BY ordinal LIMIT ?",(limit,)).fetchall()
            deadline=time.monotonic()+seconds;used=0;processed=0;stop_capacity=False
            for plan in batch:
                if processed and (time.monotonic()>=deadline or used>=MAX_SOURCE_BYTES):break
                stop_capacity=False
                owner=None
                try:
                    owner_text,folders=_open(plan["payload"])
                    owner=_blind(key,owner_text)
                    device,path,info=_latest(folders);ident=idx._identity(path);cost=ident["stat"][2]
                    if used+cost>MAX_SOURCE_BYTES:
                        if processed:break
                        raise ValueError("Source exceeds scan batch budget")
                    used+=cost
                    owner,source,rows,reused,cost=_read_plan_item(owner_text,(device,path,info,ident),key,old)
                except Exception:
                    rows=None
                with db:
                    if rows is None:
                        meta["unavailable"]+=1
                    elif (meta["assignments"]+len(rows)>MAX_ASSIGNMENTS or
                          db.execute("PRAGMA page_count").fetchone()[0]*4096>MAX_DB_BYTES-64*1024*1024):
                        meta["capacity"]=True
                        meta["unavailable"]+=1
                        stop_capacity=True
                    else:
                        _insert(db,key,owner,source,rows)
                        meta["assignments"]+=len(rows)
                        meta["unknown_vrf"]+=source["unknown_vrf"]
                        meta["reused"]+=int(reused)
                    if owner is not None:
                        db.execute("INSERT OR REPLACE INTO owner_stat VALUES (?,?,?,?)",(owner,int(rows is None or stop_capacity),
                                   source["unknown_vrf"] if rows is not None and not stop_capacity else 0,
                                   len(rows) if rows is not None and not stop_capacity else 0))
                    meta["scanned"]+=1;processed+=1
                    db.execute("UPDATE plan SET done=1 WHERE ordinal=?",(plan["ordinal"],))
                    _putmeta(db,meta)
            if meta["scanned"]==meta["total"]:
                if meta["identity"]!=_identity():raise ValueError("Audit key changed")
                meta["completed"]=meta["full_completed"]=time.time()
                with db:_putmeta(db,meta)
                db.close();db=None
                os.replace(build,ready)
                dirfd=os.open(ready.parent,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(dirfd)
                finally:os.close(dirfd)
                _ack(through=meta["watermark"])
                pending=(_events_needing_reconcile(meta["event_cursor"]) or meta["marker"]!=ip_suggestions._generation(storage)
                         or meta["gap"]!=_gap())
                return _ranked(ready,{**meta,"state":"building" if pending else "ready","pending":pending})
            return {**meta,"state":"building"}
        finally:
            if db:db.close()
            if old:old.close()


def _coverage(meta):
    partial=bool(meta["unverified_folders"] or meta["unavailable"] or meta["unknown_vrf"] or meta["capacity"])
    stale=(meta["identity"]!=_identity() or meta["marker"]!=ip_suggestions._generation(storage) or meta.get("gap")!=_gap()
           or _events_needing_reconcile(meta.get("event_cursor"))
           or (meta.get("full_completed") is not None and time.time()-meta["full_completed"]>=MAX_AGE))
    return {"total":meta["total"],"scanned":meta["scanned"],"unverified_folders":meta["unverified_folders"],
            "unavailable":meta["unavailable"],"unknown_vrf":meta["unknown_vrf"],"capacity":meta["capacity"],
            "complete":bool(meta["completed"] and not partial and not stale),"stale":stale,
            "as_of":meta["completed"] or meta["started"],"generation":meta["generation"]}


def _member_page(db,key,group,masked,page,size,verifications,ranked):
    priority="EXISTS(SELECT 1 FROM up_port WHERE member_id=member.rowid) DESC," if ranked else ""
    members=db.execute(f"SELECT owner,iface,payload FROM member WHERE group_key=? ORDER BY {priority}owner,iface LIMIT ? OFFSET ?",
                       (group,size,(page-1)*size)).fetchall()
    rows=[]
    for rec in members:
        item=_open(rec["payload"])
        if group!=_blind(key,item["address"],item["vrf"]) or rec["iface"]!=_blind(key,item["interface"]):
            raise ValueError("Invalid assignment catalogue")
        source=_open(db.execute("SELECT payload FROM source WHERE owner=?",(rec["owner"],)).fetchone()["payload"])
        if rec["owner"]!=_blind(key,source["owner"]):raise ValueError("Invalid audit owner")
        if rec["owner"] not in verifications["sources"]:
            n=source["source_identity"]["stat"][2]
            if verifications["bytes"]+n>PAGE_HASH_BYTES:
                verifications["sources"][rec["owner"]]="not verified on page"
            else:
                verifications["bytes"]+=n
                try:_verified_source(source);status="verified"
                except Exception:status="source changed or unavailable"
                verifications["sources"][rec["owner"]]=status
        status=verifications["sources"][rec["owner"]]
        rows.append({k:item[k] for k in ("address","network","interface","vrf","line")}|{
            "device":source["device"],"device_ip":source["owner"],"file":source["file"],"time":source["time"],
            "digest":item["digest"] if masked else item["admin_digest"],
            "source_verified":status=="verified","source_status":status})
    return rows


def _page_coverage(coverage,verifications):
    statuses=verifications["sources"].values()
    if any(s!="verified" for s in statuses):coverage["complete"]=False
    if any(s=="source changed or unavailable" for s in statuses):coverage["stale"]=True
    return coverage


def page(*,masked,page=1,size=10,group=None,generation=None):
    ready,build,_=_paths()
    empty={"state":"unavailable","candidates":None,"groups":[],"coverage":None}
    try:
        path=ready if ready.is_file() else build
        if not path.is_file():return empty
        db=_connect(path)
        try:
            db.execute("BEGIN")
            try:meta=_meta(db,allow_legacy=True)
            except (OSError,ValueError,sqlite3.DatabaseError,KeyError):
                if path!=ready or not build.is_file():raise
                db.close();db=_connect(build);db.execute("BEGIN")
                meta=_meta(db)
            key=envelope.duplicate_audit_key()
            if generation is not None and generation!=meta["generation"]:
                return {**empty,"state":"changed"}
            coverage=_coverage(meta)
            total=db.execute("SELECT COUNT(*) FROM candidate WHERE members>1").fetchone()[0]
            state="ready" if meta["completed"] else "building"
            ranked="port_cursor" in meta and db.execute("SELECT 1 FROM up_port LIMIT 1").fetchone() is not None
            verifications={"sources":{},"bytes":0}
            if group is not None:
                token=bytes.fromhex(group)
                rec=db.execute("SELECT members,payload FROM candidate WHERE group_key=? AND members>1",(token,)).fetchone()
                if rec is None:return {**empty,"state":"changed"}
                address,vrf=_open(rec["payload"])
                if token!=_blind(key,address,vrf):raise ValueError("Invalid audit group")
                rows=_member_page(db,key,token,masked,page,size,verifications,ranked)
                return {"state":state,"coverage":_page_coverage(coverage,verifications),"candidates":total,"group":group,
                        "address":address,"vrf":vrf,"members":rows,"member_count":rec["members"],"page":page,"size":size}
            groups=[]
            priority="""group_key IN (SELECT group_key FROM up_port GROUP BY group_key
                                      HAVING COUNT(DISTINCT port)>=2)""" if ranked else "0"
            order="priority DESC,members DESC,group_key" if ranked else "members DESC,group_key"
            # Order only opaque keys and counts. Fetch encrypted evidence for the page.
            for rec in db.execute(f"""
                    SELECT c.group_key,c.members,c.payload FROM (
                        SELECT group_key,members,{priority} AS priority FROM candidate WHERE members>1
                        ORDER BY {order} LIMIT ? OFFSET ?
                    ) page_keys JOIN candidate c ON c.group_key=page_keys.group_key
                    ORDER BY page_keys.priority DESC,c.members DESC,c.group_key
                    """,(size,(page-1)*size)):
                token=rec["group_key"];address,vrf=_open(rec["payload"])
                if token!=_blind(key,address,vrf):raise ValueError("Invalid audit group")
                groups.append({"id":token.hex(),"address":address,"vrf":vrf,"member_count":rec["members"],
                               "members":_member_page(db,key,token,masked,1,4,verifications,ranked)})
            return {"state":state,"coverage":_page_coverage(coverage,verifications),"candidates":total,"groups":groups,"page":page,"size":size}
        finally:db.close()
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,OverflowError,sqlite3.DatabaseError):return empty
