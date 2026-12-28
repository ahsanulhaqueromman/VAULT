"""Bounded encrypted vocabulary derived exclusively from masked evidence.

This catalogue is a disposable hint, never the authoritative search. A separate
background worker resumes across every saved version; a request never enumerates
backup folders or parses raw configuration. A stale source is omitted.
"""
from bisect import bisect_left, bisect_right
from functools import lru_cache
from itertools import chain
from pathlib import Path
import fcntl
import heapq
import hashlib
import sqlite3
import ipaddress
import json
import os
import tempfile
import threading
import time

from domain.backups import ip_search
from infrastructure.backups import envelope, ip_candidate_index as idx

MAX_ADDRESSES=100_000
MAX_SOURCES=50_000
MAX_ASSOCIATIONS=250_000
MAX_QUEUE_PAGES=2048
AUTO_BATCH=32
AUTO_SECONDS=5
AUTO_MAX_WAIT=600
AUTO_SOURCE_BYTES=4*1024*1024
MAX_BYTES=32*1024*1024
MAX_PLAIN_BYTES=22*1024*1024
MAX_CHECKS=60
MAX_HASH_BYTES=4*1024*1024
LIMIT=15
_LOCK=threading.BoundedSemaphore(2)


def _location(storage):
    # Bound to this backup root; catalogue is not itself a backup version.
    return storage.root().parent / ('.'+storage.root().name+'-ip-suggestions.enc')


def _marker(storage):
    return _location(storage).with_suffix('.generation')


def _generation(storage):
    try:
        return idx._stat(_marker(storage))
    except (OSError,ValueError):
        return None


def mark_changed(root):
    """Serialize tiny marker writes and return the exact predecessor/successor.

    The duplicate journal binds each changed folder to this transition. A
    lost append cannot be hidden by a different folder's later event.
    """
    tmp=None
    try:
        p=(root.parent / ('.'+root.name+'-ip-suggestions.enc')).with_suffix('.generation')
        fd=os.open(p.with_suffix('.generation-lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            try:before=idx._stat(p)
            except FileNotFoundError:before=None
            # Replace rather than overwrite: adjacent generations cannot share
            # an inode even on a coarse-timestamp filesystem.
            fd,tmp=tempfile.mkstemp(prefix='.generation-',dir=p.parent)
            with os.fdopen(fd,'wb') as fh:fh.write(os.urandom(16))
            os.replace(tmp,p);tmp=None
            return [before,idx._stat(p)]
    except (OSError,ValueError):
        return None
    finally:
        if tmp is not None:
            try:Path(tmp).unlink(missing_ok=True)
            except OSError:pass


def _identity(storage):
    return [str(storage.root()),idx.PARSER_REVISION,idx._key_generation()]


def _empty(storage):
    return dict(version=2,identity=_identity(storage),generation=_generation(storage),
                cursor=['',''],complete=False,examined=0,deferred=0,truncated=False,
                entries={},sources={},associations=0,estimated_bytes=8192,auto_updated=False)


def _read(path,identity):
    meta=idx._stat(path)
    if meta[2]>MAX_BYTES:
        raise ValueError('Suggestion catalogue exceeds budget')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:
        raise ValueError('Suggestion catalogue exceeds budget')
    obj=json.loads(envelope.open_ip_suggestions(raw))
    if (obj.get('version')!=2 or obj.get('identity')!=identity or
        len(obj['entries'])>MAX_ADDRESSES or len(obj['sources'])>MAX_SOURCES or obj['associations']>MAX_ASSOCIATIONS or obj['estimated_bytes']>MAX_PLAIN_BYTES):
        raise ValueError('Stale suggestion catalogue')
    return obj


def _save(path,obj):
    raw=envelope.seal_ip_suggestions(json.dumps(obj,separators=(',',':')).encode())
    if len(raw)>MAX_BYTES:
        raise ValueError('Suggestion catalogue exceeds budget')
    fd,tmp=tempfile.mkstemp(prefix='.ip-suggestions-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _evidence(storage,src,ident,*,backfill):
    """Only the worker may prepare missing indexes. Use verified masked facts."""
    try:
        facts,digest,_=idx._load(src,True,ident)
        if idx._digest(src)==digest and idx._identity(src)==ident:
            return facts,digest
    except (OSError,ValueError,TypeError,KeyError):
        pass
    if not backfill or not idx.build(src,storage.read_text,max_chars=ip_search.MAX_CANDIDATE_CHARS):
        raise ValueError("Missing or stale IP evidence")
    facts,digest,_=idx._load(src,True,ident)
    if idx._digest(src)!=digest or idx._identity(src)!=ident:
        raise ValueError("Source changed during indexing")
    return facts,digest


def build_batch(storage,*,limit,seconds,reset=False,backfill=False):
    path=_location(storage)
    path.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(path.with_suffix('.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            obj=_read(path,_identity(storage)) if not reset else _empty(storage)
        except (OSError,ValueError,TypeError,KeyError):
            obj=_empty(storage)
        if backfill and obj['deferred'] and not obj.get('backfill'):
            # One repair pass for a legacy catalogue built without sidecars.
            obj=_empty(storage)
        if obj['complete']:
            return obj
        if backfill:
            obj['backfill']=True
        cursor=tuple(obj['cursor']); examined=0; more=False
        deadline=time.monotonic()+seconds
        for folder,stamp in sorted(storage.device_folders(strict=True),key=lambda x:x[0].name):
            if folder.name<cursor[0]:
                continue
            for file in sorted(storage.versions(folder,stamp),key=lambda x:x.relative_to(folder).as_posix()):
                key=(folder.name,file.relative_to(folder).as_posix())
                if key<=cursor:
                    continue
                if examined>=limit or (examined and time.monotonic()>=deadline):
                    more=True;break
                examined+=1;obj['examined']+=1;obj['cursor']=list(key)
                try:
                    src=storage.resolve(*key); ident=idx._identity(src)
                    facts,digest=_evidence(storage,src,ident,backfill=backfill)
                    _replace_source(obj,key,ident,digest,facts)
                except Exception:
                    obj['deferred']+=1
            if more:break
        obj['complete']=not more
        # Never write under changed recovery key, staging/root or parser identity.
        if obj['identity']!=_identity(storage):
            raise ValueError('Recovery key changed during catalogue build; retry with reset')
        _save(path,obj)
        return obj


@lru_cache(maxsize=1)
def _cached(path,stat_key,identity_text):
    obj=_read(path,json.loads(identity_text))
    ranges={4:[],6:[]};suffix={}
    for ip in obj['entries']:
        addr=ipaddress.ip_address(ip);num=int(addr)
        ranges[addr.version].append(num)
        if addr.version==4:
            for bits in (16,24):
                suffix.setdefault((bits,num&((1<<bits)-1)),[]).append(num)
    for values in (*ranges.values(),*suffix.values()):
        values.sort()
    return obj,ranges,suffix,sorted(obj['entries'])


def _completions(query,ordered):
    """Complete an unfinished IPv4 octet without changing actual search semantics."""
    prefix=query.text
    if "." not in prefix or ":" in prefix or "/" in prefix or prefix.startswith("."):
        return
    for i in range(bisect_left(ordered,prefix),len(ordered)):
        if not ordered[i].startswith(prefix):
            break
        yield int(ipaddress.IPv4Address(ordered[i]))


def suggest(storage,query):
    empty=dict(ips=[],coverage='unavailable',indexed=0,checked=0)
    if not _LOCK.acquire(blocking=False):
        return dict(empty,coverage='busy')
    try:
        path=_location(storage)
        try:
            obj,ranges,suffix,ordered=_cached(path,tuple(idx._stat(path)),json.dumps(_identity(storage)))
        except (OSError,ValueError,TypeError,KeyError):
            return empty
        stale=obj['generation']!=_generation(storage)
        coverage='stale' if stale else ('partial' if not obj['complete'] or obj['deferred'] or obj['truncated'] or obj.get('auto_updated') else 'indexed')
        if query.address is not None:
            version=query.address.version
            candidates=iter([int(query.address)]) if str(query.address) in obj['entries'] else iter(())
        else:
            version=query.network.version if query.network is not None else 4
            values=ranges[version]; lo=hi=0
            if query.network is not None:
                lo=bisect_left(values,int(query.network.network_address));hi=bisect_right(values,int(query.network.broadcast_address))
            # Generator, not a full slice, for broad ranges.
            prefix=(values[i] for i in range(lo,hi))
            svals=()
            if query.suffix:
                n=int.from_bytes(bytes(query.suffix),'big')
                svals=suffix.get((8*len(query.suffix),n),())
            candidates=heapq.merge(prefix,svals)
        ips=[];checked=0;total=0;source_valid={};seen=set()
        for n in chain(candidates,_completions(query,ordered)):
            if n in seen:continue
            seen.add(n)
            if checked>=MAX_CHECKS or len(ips)>=LIMIT:break
            checked+=1
            ip=str(ipaddress.IPv4Address(n) if version==4 else ipaddress.IPv6Address(n))
            valid=False
            for si in obj['entries'][ip]:
                if len(source_valid)>=MAX_CHECKS and si not in source_valid:
                    coverage='partial';break
                if si not in source_valid:
                    try:
                        key,ident,digest,_,_=obj['sources'][si]
                        src=storage.resolve(*key)
                        size=ident['stat'][2]
                        if total+size>MAX_HASH_BYTES:
                            coverage='partial';break
                        total+=size
                        source_valid[si]=(idx._identity(src)==ident and idx._digest(src)==digest and idx._identity(src)==ident)
                    except Exception:
                        source_valid[si]=False
                if source_valid.get(si):
                    valid=True;break
                coverage='stale'
            if valid:
                ips.append(ip)
        # Recheck recovery key and generation after source validation.
        if obj['identity']!=_identity(storage):
            return empty
        if obj['generation']!=_generation(storage):
            coverage='stale'
        return dict(ips=ips,coverage=coverage,indexed=len(obj['entries']),checked=checked,
                    building=not obj['complete'],examined=obj['examined'])
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        return empty
    finally:
        _LOCK.release()


def _source_id(key):
    return hashlib.sha256(json.dumps(list(key),separators=(',',':')).encode()).hexdigest()


def _remove_source(obj,si):
    old=obj['sources'].pop(si,None)
    if old is None:return
    obj['estimated_bytes']-=old[4]
    for ip in old[3]:
        sources=obj['entries'].get(ip,[])
        if si in sources:
            sources.remove(si);obj['associations']-=1
        if not sources:obj['entries'].pop(ip,None)


def _replace_source(obj,key,ident,digest,facts):
    si=_source_id(key)
    _remove_source(obj,si)
    ips=sorted(set(str(ipaddress.IPv4Address(a) if v==4 else ipaddress.IPv6Address(a)) for v,a,_,_ in facts))
    if len(obj['sources'])>=MAX_SOURCES:
        obj['truncated']=True;return
    kept=[]
    # Conservative JSON upper bound avoids a capacity-limited batch getting
    # stuck forever on the encrypted file limit. Source ID appears once in its
    # source key and once per association; each IP may appear twice.
    cost=len(json.dumps([list(key),ident,digest],separators=(',',':'),ensure_ascii=True))+256
    for ip in ips:
        delta=96+2*len(ip)
        if (obj['associations']>=MAX_ASSOCIATIONS or
            (ip not in obj['entries'] and len(obj['entries'])>=MAX_ADDRESSES) or
            obj['estimated_bytes']+cost+delta>MAX_PLAIN_BYTES):
            obj['truncated']=True;continue
        obj['entries'].setdefault(ip,[]).append(si);kept.append(ip)
        obj['associations']+=1;cost+=delta
    if kept:
        obj['estimated_bytes']+=cost
        obj['sources'][si]=[list(key),ident,digest,kept,cost]


def _queue_path(root):
    return root.parent / ('.'+root.name+'-ip-suggestion-events.sqlite3')


def _connect_queue(root):
    """Only authenticated ciphertext, numeric sequence and no topology."""
    path=_queue_path(root)
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    os.close(fd)
    con=sqlite3.connect(path,timeout=.05)
    try:
        con.execute('PRAGMA synchronous=FULL')
        con.execute('PRAGMA max_page_count='+str(MAX_QUEUE_PAGES))
        con.execute('CREATE TABLE IF NOT EXISTS pending (id INTEGER PRIMARY KEY AUTOINCREMENT, event BLOB NOT NULL, created INTEGER NOT NULL DEFAULT 0)')
        if 'created' not in {row[1] for row in con.execute('PRAGMA table_info(pending)')}:
            con.execute('ALTER TABLE pending ADD COLUMN created INTEGER NOT NULL DEFAULT 0')
    except Exception:
        con.close();raise
    return con


def enqueue(root,path,*,folder=False):
    """Bounded best-effort encrypted event; never rebuild catalogue at ingestion."""
    try:
        root=Path(root).resolve()
        relative=Path(path).resolve().relative_to(root)
        if not relative.parts or (not folder and len(relative.parts)<2):return
        key=[relative.parts[0],None if folder else Path(*relative.parts[1:]).as_posix()]
        raw=envelope.seal_ip_suggestion_event(json.dumps([str(root),key],separators=(',',':')).encode())
        if len(raw)>16384:return
        con=_connect_queue(root)
        try:
            with con:con.execute('INSERT INTO pending(event,created) VALUES (?,?)',(raw,int(time.time())))
        finally:con.close()
    except Exception:
        return


@lru_cache(maxsize=1)
def _pass_complete(path,stat_key,identity_text):
    obj=_read(path,json.loads(identity_text))
    return obj['complete'] and (not obj['deferred'] or obj.get('backfill'))


def refresh(storage):
    """Start or resume an all-version pass, then follow encrypted change events."""
    path=_location(storage)
    try:
        identity=_identity(storage)
    except FileNotFoundError:
        # A fresh installation may not have its first recovery key yet.
        return {"state":"waiting"}
    try:
        ready=_pass_complete(path,tuple(idx._stat(path)),json.dumps(identity))
    except (OSError,ValueError,TypeError,KeyError):
        ready=False
    if not ready:
        try:
            obj=build_batch(storage,limit=100,seconds=AUTO_SECONDS,backfill=True)
        except BlockingIOError:
            return {"state":"building"}
        if not obj['complete']:
            return {"state":"building"}
    count=maintain(storage,force=True)
    return {"state":"building" if count>=AUTO_BATCH else "ready"}


def maintain(storage,*,force=True):
    """One bounded delta batch for an existing catalogue.

    Deltas stay provisional: an external/manual change, full queue or crash
    might omit events. Every returned source is revalidated. Only a full
    explicit pass can reestablish stronger indexed coverage.
    """
    root=storage.root()
    if not _queue_path(root).is_file():return 0
    path=_location(storage)
    if not path.is_file():return 0
    fd=os.open(path.with_suffix('.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'rb') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return 0
        try:con=_connect_queue(root)
        except sqlite3.DatabaseError as exc:
            if getattr(exc,'sqlite_errorcode',None) not in (sqlite3.SQLITE_CORRUPT,sqlite3.SQLITE_NOTADB):raise
            # Under catalogue lock, keep one corrupt derivative for diagnosis and
            # permit future enqueues into a clean queue. Never imply lost events
            # were processed; an explicit full pass recovers historical coverage.
            queue=_queue_path(root);quarantine=queue.with_suffix('.corrupt')
            if quarantine.exists():return 0
            os.replace(queue,quarantine);mark_changed(root)
            clean=_connect_queue(root);clean.close();return 0
        try:
            rows=con.execute('SELECT id,event,created FROM pending ORDER BY id LIMIT ?',(AUTO_BATCH,)).fetchall()
            if not rows:return 0
            # Skip decrypt/rewrite on idle or sparse young batches. The 60-second
            # scheduler keeps a backlog moving; one isolated save waits up to 10 minutes.
            if not force and len(rows)<AUTO_BATCH and time.time()-rows[0][2]<AUTO_MAX_WAIT:return 0
            try:obj=_read(path,_identity(storage))
            except (OSError,ValueError,TypeError,KeyError):return 0
            deadline=time.monotonic()+AUTO_SECONDS;used=0;acked=[]
            for event_id,raw,created in rows:
                if acked and time.monotonic()>=deadline:break
                try:
                    source_root,key=json.loads(envelope.open_ip_suggestion_event(raw))
                    if source_root!=str(root) or len(key)!=2:raise ValueError('Invalid event')
                except Exception:
                    obj['deferred']+=1;acked.append(event_id);continue
                if key[1] is None:
                    for si,entry in list(obj['sources'].items()):
                        if entry[0][0]==key[0]:_remove_source(obj,si)
                else:
                    try:
                        source=storage.resolve(*key);ident=idx._identity(source)
                    except Exception:
                        _remove_source(obj,_source_id(key))
                    else:
                        if used+ident['stat'][2]>AUTO_SOURCE_BYTES:
                            if acked:break
                            _remove_source(obj,_source_id(key));obj['deferred']+=1
                        else:
                            used+=ident['stat'][2]
                            try:
                                facts,digest=_evidence(storage,source,ident,backfill=True)
                                _replace_source(obj,key,ident,digest,facts)
                            except Exception:
                                _remove_source(obj,_source_id(key));obj['deferred']+=1
                acked.append(event_id)
            if not acked:return 0
            obj['auto_updated']=True
            obj['generation']=_generation(storage)
            if obj['identity']!=_identity(storage):return 0
            # Save before acknowledgement; replay is idempotent after crash.
            _save(path,obj)
            with con:
                con.executemany('DELETE FROM pending WHERE id=?',[(n,) for n in acked])
            return len(acked)
        finally:
            con.close()
