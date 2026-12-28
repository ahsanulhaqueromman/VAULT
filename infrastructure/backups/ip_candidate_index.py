"""Authenticated, disposable query-independent negative index for saved snapshots.

Only address/version/prefix/assigned facts are persisted, encrypted under a separate
recovery-key domain. Positive queries go through the original authorized parser.
Every negative re-hashes original bytes; index is never proof if source is missing,
modified, unreadable, or the recovery-key generation changed. No mutable SQL schema.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from django.conf import settings

from domain.backups import ip_search, secret_masking
from infrastructure.backups import envelope

VERSION=2
PARSER_REVISION=hashlib.sha256(Path(ip_search.__file__).read_bytes()+Path(secret_masking.__file__).read_bytes()).hexdigest()
MAX_INGEST_CHARS=256_000
MAX_SOURCE_BYTES=8*1024*1024
MAX_INDEX_BYTES=4*1024*1024


def _stat(path):
    value=Path(path).lstat()
    if not stat.S_ISREG(value.st_mode):
        raise ValueError("IP index source must be a regular file")
    return [value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns]


def _key_generation():
    key=Path(settings.FERNET_KEY_FILE)
    old=key.with_name(key.name+".old")
    primary=_stat(key)
    try:
        previous=_stat(old)
    except FileNotFoundError:
        previous=None
    return [primary,previous]


def _identity(path):
    source=_stat(path)
    if source[2]>MAX_SOURCE_BYTES:
        raise ValueError("IP index source exceeds budget")
    return {"source":str(Path(path).resolve(strict=True)),"stat":source,"key":_key_generation()}


def _digest(path):
    h=hashlib.sha256(); total=0
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("IP index source must be a regular file")
        for block in iter(lambda:stream.read(65536),b""):
            total+=len(block)
            if total>MAX_SOURCE_BYTES:
                raise ValueError("IP index source exceeds budget")
            h.update(block)
    return h.hexdigest()


def sidecar(path,masked):
    path=Path(path)
    return path.with_name(path.name+(".ipidx-operator" if masked else ".ipidx-admin"))


def _load(path,masked,identity):
    derived=sidecar(path,masked)
    meta=_stat(derived)
    if meta[2]>MAX_INDEX_BYTES:
        raise ValueError("IP index exceeds budget")
    fd=os.open(derived,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Invalid IP index file")
        raw=stream.read(MAX_INDEX_BYTES+1)
    if len(raw)>MAX_INDEX_BYTES:
        raise ValueError("IP index exceeds budget")
    data=json.loads(envelope.open_ip_index(raw))
    if not isinstance(data,dict) or data.get("version")!=VERSION or data.get("parser")!=PARSER_REVISION or data.get("masked") is not masked or data.get("identity")!=identity:
        raise ValueError("Stale IP evidence index")
    facts=data.get("facts")
    digest=data.get("sha256")
    opaque=data.get("opaque")
    if not isinstance(facts,list) or len(facts)>ip_search.MAX_CANDIDATE_FACTS or not isinstance(digest,str) or len(digest)!=64 or type(opaque) is not bool or (masked and opaque):
        raise ValueError("Invalid IP evidence index")
    return facts,digest,opaque


def _save(path,masked,identity,facts,*,opaque=False):
    """Best effort derivative only. Never obstruct backup or source search."""
    tmp=None
    try:
        if _identity(path)!=identity or len(facts)>ip_search.MAX_CANDIDATE_FACTS:
            return
        digest=_digest(path)
        if _identity(path)!=identity:
            return
        payload=json.dumps({"version":VERSION,"parser":PARSER_REVISION,"masked":masked,"identity":identity,
                            "sha256":digest,"facts":facts,"opaque":opaque},separators=(",",":"),ensure_ascii=True).encode()
        if len(payload)>MAX_INDEX_BYTES:
            return
        encoded=envelope.seal_ip_index(payload)
        if len(encoded)>MAX_INDEX_BYTES:
            return
        dest=sidecar(path,masked)
        fd,tmp=tempfile.mkstemp(prefix="."+dest.name+".",suffix=".part-index",dir=str(dest.parent))
        with os.fdopen(fd,"wb") as stream:
            stream.write(encoded)
        if _identity(path)!=identity:
            return
        os.replace(tmp,dest); tmp=None
        try:
            valid=_identity(path)==identity
        except (OSError,ValueError):
            valid=False
        if not valid:
            dest.unlink(missing_ok=True)
    except (OSError,ValueError,TypeError,OverflowError):
        pass
    finally:
        if tmp is not None:
            try: Path(tmp).unlink(missing_ok=True)
            except OSError: pass


def probe(path,query,masked):
    """(verified negative, optional writer for completed original parse)."""
    try:
        identity=_identity(path)
    except (OSError,ValueError):
        return False,None
    try:
        facts,digest,opaque=_load(path,masked,identity)
        if opaque or ip_search.candidate_may_match(query,facts):
            return False,None
        # Exact source bytes, not merely path/mtime, must match the authenticated
        # index. Key-generation identity ensures removed recovery keys cannot
        # produce a false latest-readable claim.
        if _digest(path)==digest and _identity(path)==identity:
            return True,None
    except (OSError,ValueError,TypeError,OverflowError):
        pass
    return False,lambda facts,opaque=False:_save(path,masked,identity,facts,opaque=opaque)


class AdaptiveProbe:
    """Avoid paying index decode cost repeatedly in high-hit search stretches.

    Every bypass is an ordinary exact scan, never a skipped snapshot. Unindexed
    files with a writer do not count as expensive positive hits; resample after
    48 bypasses so a later negative-heavy region can use the index again.
    """
    def __init__(self):
        self.samples=0
        self.positives=0
        self.remaining=0

    def check(self,path,query,masked):
        if self.remaining:
            self.remaining-=1
            return False,None,True
        negative,writer=probe(path,query,masked)
        if negative or writer is None:
            self.samples+=1
            self.positives+=int(not negative)
            if self.samples>=16:
                if self.positives>=12:
                    self.remaining=48
                self.samples=self.positives=0
        return negative,writer,False


def admin_writer(writer,text):
    """Never persist IP-looking secret values. Raw-only evidence stays opaque."""
    def finish(raw_facts):
        try:
            visible=secret_masking.mask(text)
            masked_facts=raw_facts if visible==text else ip_search.candidate_facts(visible)
            if masked_facts is not None:
                writer(masked_facts,opaque=masked_facts!=raw_facts)
        except Exception:
            return  # derivative failure cannot alter query result
    return finish


def build(path,read_text,*,max_chars=MAX_INGEST_CHARS):
    """Bounded best-effort ingestion/backfill of immutable snapshot, both roles."""
    try:
        identity=_identity(path)
        if identity["stat"][2]>max_chars*2:
            return False
        text=read_text(path)
        if _identity(path)!=identity or len(text)>max_chars:
            return False
        visible=secret_masking.mask(text)
        masked_facts=ip_search.candidate_facts(visible)
        if masked_facts is None:
            return False
        _save(path,True,identity,masked_facts)
        raw_facts=masked_facts if visible==text else ip_search.candidate_facts(text)
        # Unknown/different raw tokens make this admin sidecar opaque; only
        # masked-visible facts are persisted in either role's derivative.
        _save(path,False,identity,masked_facts,opaque=raw_facts!=masked_facts)
        return ready(path)
    except Exception:
        return False


def ready(path):
    """For prewarm only: both complete authenticated role indexes are present."""
    try:
        identity=_identity(path)
        _,admin_digest,_=_load(path,False,identity)
        _,operator_digest,_=_load(path,True,identity)
        return admin_digest==operator_digest==_digest(path) and _identity(path)==identity
    except (OSError,ValueError,TypeError,OverflowError):
        return False


def remove(path):
    for masked in (False,True):
        try: sidecar(path,masked).unlink(missing_ok=True)
        except OSError: pass
