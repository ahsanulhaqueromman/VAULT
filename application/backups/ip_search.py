"""Resumable bounded configuration IP search sessions; saved files only."""
from dataclasses import dataclass, field, replace
import ipaddress
import secrets
import threading
import time

from domain.backups import ip_search
from domain.devices.rules import PAGE_SIZES
from domain.shared.errors import Conflict, DomainError, Unavailable, ValidationError

TTL_SECONDS=600
MAX_SESSIONS=8
MAX_OWNER_SESSIONS=2
SCAN_SECONDS=8
SCAN_FILES=200
SCAN_ROWS=1000
RETAIN_ROWS=5000
DUPLICATE_KEYS=10000
DUPLICATE_ASSIGNMENTS=50000
DUPLICATE_PEER_EXAMPLES=4
MATCH_DEVICE_KEYS=100000
NETWORK_EXAMPLES=12


@dataclass
class _Search:
    owner: int
    masked: bool
    query: object
    scope: str
    files: object
    last: float
    lock: object = field(default_factory=threading.Lock)
    pending: object = None
    source: object = None
    rows: list = field(default_factory=list)
    offset: int = 0
    matches: int = 0
    kinds: dict = field(default_factory=dict)
    exact_assignments: int = 0
    latest_assignments: int = 0
    exact_networks: int = 0
    network_examples: dict = field(default_factory=dict)
    networks_limited: bool = False
    scanned: int = 0
    indexed_negatives: int = 0
    indexed_bypasses: int = 0
    skipped: int = 0
    skipped_examples: list = field(default_factory=list)
    devices: int = 0
    last_device: str = ""
    done: bool = False
    scan_error: bool = False
    dup_overflow: bool = False
    owner_uncertain: bool = False
    vrf_uncertain: bool = False
    duplicates: dict = field(default_factory=dict)
    duplicate_assignments: int = 0
    matched_owners: dict = field(default_factory=dict)
    matched_folders: dict = field(default_factory=dict)
    match_devices_overflow: bool = False
    latest_first_skip: set = field(default_factory=set)
    matched_current: set = field(default_factory=set)
    matched_historical: set = field(default_factory=set)
    matched_latest_unverified: set = field(default_factory=set)


class IpSearchSessions:
    def __init__(self, queries):
        self.queries=queries
        self.entries={}
        self.lock=threading.Lock()

    @staticmethod
    def _close(entry):
        for source in (entry.pending,entry.files):
            close=getattr(source,"close",None)
            if close:
                close()

    def _drop(self,key):
        entry=self.entries.pop(key,None)
        if entry:
            self._close(entry)

    def _prune(self,now):
        for key in list(self.entries):
            state=self.entries[key]
            if now-state.last>=TTL_SECONDS and not state.lock.locked():
                self._drop(key)

    def request(self,*,owner,masked,action="start",token=None,q="",relation="exact",scope="latest",page=1,size=10):
        if action not in ("start","page","continue"):
            raise ValidationError("Invalid IP search action")
        try:
            page,size=int(page),int(size)
        except (TypeError,ValueError):
            raise ValidationError("Invalid IP search page")
        if page<1 or size not in PAGE_SIZES:
            raise ValidationError("Invalid IP search page")
        now=time.monotonic()
        with self.lock:
            self._prune(now)
            if action=="start":
                if token is not None or page!=1 or scope not in ("latest","history","latest_first"):
                    raise ValidationError("Start a new IP search from page 1")
                query=ip_search.parse_query(q,relation)
                if relation=="direct" and not query.partial_octets:
                    # Use the same predicate for the sidecar and the original file.
                    query=replace(query,include_covering=True)
                owned=[k for k,v in self.entries.items() if v.owner==owner]
                if len(owned)>=MAX_OWNER_SESSIONS:
                    candidates=[k for k in owned if not self.entries[k].lock.locked()]
                    if not candidates:
                        raise Unavailable("Your IP searches are busy; try again")
                    self._drop(min(candidates,key=lambda k:self.entries[k].last))
                if len(self.entries)>=MAX_SESSIONS:
                    candidates=[k for k,v in self.entries.items() if not v.lock.locked()]
                    if not candidates:
                        raise Unavailable("IP searches are busy; try again")
                    self._drop(min(candidates,key=lambda k:self.entries[k].last))
                token=secrets.token_urlsafe(24)
                entry=_Search(owner,bool(masked),query,scope,None,now)
                indexed_reader=getattr(self.queries,"indexed_ip_search_configs",None)
                if indexed_reader is not None:
                    entry.files=iter(indexed_reader(masked,scope=="history",query,latest_first_skip=entry.latest_first_skip if scope=="latest_first" else None))
                else:
                    entry.files=iter(self.queries.ip_search_configs(masked,False,latest_first_skip=entry.latest_first_skip) if scope=="latest_first" else self.queries.ip_search_configs(masked,scope=="history"))
                self.entries[token]=entry
            else:
                entry=self.entries.get(token) if isinstance(token,str) and len(token)<=64 else None
                if (not entry or entry.owner!=owner or entry.masked!=bool(masked) or now-entry.last>=TTL_SECONDS):
                    raise Conflict("IP search expired or unavailable; start a new search")
            if not entry.lock.acquire(blocking=False):
                raise Unavailable("This IP search is busy; try again")
            entry.last=now
        try:
            if action in ("start","continue") and not entry.done:
                self._scan(entry)
            return self._page(entry,token,page,size)
        finally:
            with self.lock:
                entry.last=time.monotonic()
                entry.lock.release()

    @staticmethod
    def _remember_duplicate(entry,row):
        if entry.scope not in ("latest","latest_first") or (entry.scope=="latest_first" and not row["newest"]):
            return
        addr=ip_search.duplicate_address(row)
        if addr is None:
            return
        if not ip_search.matches_host(entry.query,addr):
            return
        key=ip_search.duplicate_key(row)
        if key is None:
            entry.vrf_uncertain=True
            return
        assignment=(row["device_identity"],row["interface"])
        verified=row["owner_verified"]
        if not verified:
            entry.owner_uncertain=True
        existing=entry.duplicates.get(key)
        if existing is not None and assignment in existing:
            return
        if ((existing is None and len(entry.duplicates)>=DUPLICATE_KEYS)
                or entry.duplicate_assignments>=DUPLICATE_ASSIGNMENTS):
            entry.dup_overflow=True
            return
        evidence={k:row[k] for k in ("device","interface","vrf","file","time","line","digest","owner_verified","network")}
        entry.duplicates.setdefault(key,{})[assignment]=evidence
        entry.duplicate_assignments+=1

    @staticmethod
    def _network_example(entry,row):
        """Keep the most specific network evidence across pages and scan batches."""
        network=row["network"]
        if not network:
            return
        prefix=int(network.rsplit("/",1)[1])
        if not prefix:
            return
        key=(row["device_identity"],network,row["interface"],row["vrf"],row["kind"])
        rank=(row["newest"],not row["disabled"],prefix,row["kind"]=="assigned",
              row["relation"].startswith("exact"),row["time"])
        examples=entry.network_examples
        if key in examples and examples[key][0]>=rank:
            return
        if key not in examples and len(examples)>=NETWORK_EXAMPLES:
            entry.networks_limited=True
            weakest=min(examples,key=lambda k:examples[k][0])
            if examples[weakest][0]>=rank:
                return
            del examples[weakest]
        examples[key]=(rank,{k:row[k] for k in (
            "network","address","device","kind","vrf","interface","disabled","file","time",
            "newest","latest_unverified","line","digest","relation")})

    def _scan(self,entry):
        deadline=time.monotonic()+SCAN_SECONDS
        files=added=0
        while time.monotonic()<deadline and added<SCAN_ROWS:
            if entry.pending is None:
                if files>=SCAN_FILES:
                    break
                try:
                    dev,info,text=next(entry.files)
                except StopIteration:
                    entry.done=True
                    self._close(entry)
                    break
                except (OSError,DomainError):
                    entry.done=True
                    entry.scan_error=True
                    self._close(entry)
                    break
                files+=1
                if info.get("progress_only"):
                    continue
                identity=info.get("device_identity") or "folder:"+dev
                if identity!=entry.last_device:
                    entry.devices+=1
                    entry.last_device=identity
                if text is None:
                    entry.skipped+=1
                    if len(entry.skipped_examples)<20:
                        entry.skipped_examples.append({"device":dev,"file":info.get("file",""),
                                                       "reason":info.get("skip_reason","Unreadable saved backup")})
                    continue
                entry.scanned+=1
                if info.get("index_negative"):
                    entry.indexed_negatives+=1
                    continue
                if info.get("index_bypassed"):
                    entry.indexed_bypasses+=1
                entry.source={"device":dev,"file":info["file"],"time":info["time"],"newest":bool(info.get("newest")),
                              "device_identity":identity,"owner_verified":bool(info.get("owner_verified")),
                              "latest_unverified":bool(info.get("latest_unverified"))}
                writer=info.get("index_writer")
                entry.pending=iter(ip_search.find_matches(text,entry.query,on_candidates=writer) if writer is not None else ip_search.find_matches(text,entry.query))
            try:
                match=next(entry.pending)
            except StopIteration:
                entry.pending=None
                entry.source=None
                continue
            row={**entry.source,**match}
            added+=1
            if entry.query.include_covering:
                self._network_example(entry,row)
                if entry.query.network is not None and row["network"]==str(entry.query.network):
                    entry.exact_networks+=1
                if row["relation"] in ("network contains IP","network contains query","network overlap"):
                    # Context alone must not stop a search for an older direct hit.
                    continue
            entry.matches+=1
            entry.kinds[row["kind"]]=entry.kinds.get(row["kind"],0)+1
            if row["kind"]=="assigned" and row["relation"].startswith("exact"):
                entry.exact_assignments+=1
                if row["newest"] and not row["disabled"]:
                    entry.latest_assignments+=1
            # Count only genuinely matching identities across every batch and
            # historical snapshot, not scanned files or aliases. Unknown folder
            # identity is reported separately, never certified as a device.
            index = entry.matched_owners if row["owner_verified"] else entry.matched_folders
            identity = row["device_identity"]
            if identity not in index:
                if len(entry.matched_owners)+len(entry.matched_folders)>=MATCH_DEVICE_KEYS:
                    entry.match_devices_overflow=True
                else:
                    index[identity]=len(index)+1
            row["device_group"] = (("owner:" if row["owner_verified"] else "folder:")+str(index[identity])) if identity in index else None
            if entry.scope=="latest_first":
                entry.latest_first_skip.add(identity)
                if row["owner_verified"] and identity in index:
                    if row["newest"]: entry.matched_current.add(identity)
                    elif row["latest_unverified"]: entry.matched_latest_unverified.add(identity)
                    else: entry.matched_historical.add(identity)
            self._remember_duplicate(entry,row)
            entry.rows.append(row)
            # Retain a bounded rolling window of complete 100-row groups.
            # Old page numbers stay stable for every supported size.
            if len(entry.rows)>RETAIN_ROWS:
                evict=min(100,len(entry.rows))
                del entry.rows[:evict]
                entry.offset+=evict

    @staticmethod
    def _page(entry,token,page,size):
        first_page=entry.offset//size+1
        last_page=max(first_page,(entry.matches+size-1)//size)
        page=min(max(page,first_page),last_page)
        first=(page-1)*size-entry.offset
        result=[]
        peer_summaries={}
        complete=entry.done and not entry.skipped and not entry.scan_error
        duplicate_complete=entry.scope in ("latest","latest_first") and complete and not entry.dup_overflow and not entry.owner_uncertain and not entry.vrf_uncertain
        for original in entry.rows[first:first+size]:
            row=dict(original)
            key=ip_search.duplicate_key(row) if entry.scope=="latest" or (entry.scope=="latest_first" and row["newest"]) else None
            peers=entry.duplicates.get(key,{})
            # Only actual configured hosts within query, not merely overlapping networks.
            if key:
                addr=ipaddress.ip_address(row["address"])
                if not ip_search.matches_host(entry.query,addr):
                    peers={}
            identity=(row.pop("device_identity"),row["interface"])
            # One peer summary per host/VRF key per page, avoiding repeatedly
            # traversing large peer groups for every visible matching row.
            if peers and key not in peer_summaries:
                verified=[]; unknown=[]; known_devices=set(); unknown_folders=set(); verified_count=0
                for peer_id,peer in peers.items():
                    target=verified if peer["owner_verified"] else unknown
                    if len(target)<DUPLICATE_PEER_EXAMPLES+1:
                        target.append((peer_id,peer))
                    if peer["owner_verified"]:
                        known_devices.add(peer_id[0]); verified_count+=1
                    else:
                        unknown_folders.add(peer_id[0])
                peer_summaries[key]=(verified+unknown,known_devices,unknown_folders,verified_count)
            samples,known_devices,unknown_folders,verified_count=peer_summaries.get(key,([],set(),set(),0)) if peers else ([],set(),set(),0)
            tracked=identity in peers
            other_count=len(peers)-int(tracked)
            other_verified=verified_count-int(tracked and row["owner_verified"])
            row["duplicate_candidate"]=other_count>0
            row["duplicate_identity_uncertain"]=row["duplicate_candidate"] and (not row["owner_verified"] or other_verified<1)
            examples=[peer for peer_id,peer in samples if peer_id!=identity][:DUPLICATE_PEER_EXAMPLES] if row["duplicate_candidate"] else []
            row["duplicate_peers"]=examples
            row["duplicate_peer_count"]=other_count
            row["duplicate_verified_device_count"]=len(known_devices)+int(bool(peers) and row["owner_verified"] and identity[0] not in known_devices)
            row["duplicate_unverified_folder_count"]=len(unknown_folders)+int(bool(peers) and not row["owner_verified"] and identity[0] not in unknown_folders)
            row["duplicate_peer_count_complete"]=duplicate_complete
            row["duplicate_peer_examples_limited"]=other_count>len(examples)
            result.append(row)
        return {"token":token,"query":entry.query.text,"relation":entry.query.relation,"scope":entry.scope,
                "kinds":dict(entry.kinds),"exact_assignments":entry.exact_assignments,"exact_networks":entry.exact_networks,
                "latest_assignments":entry.latest_assignments,
                "networks":[sample for _,sample in sorted(entry.network_examples.values(),key=lambda pair:pair[0],reverse=True)],
                "networks_limited":entry.networks_limited,
                "prefix_network":str(entry.query.network) if entry.query.network else None,
                "partial_octets":entry.query.partial_octets,
                "prefix_octets":".".join(str(n) for n in entry.query.network.network_address.packed[:entry.query.network.prefixlen//8])
                    if entry.query.partial_octets and entry.query.network else None,
                "suffix":".".join(map(str,entry.query.suffix)) if entry.query.suffix else None,
                "matched_devices":len(entry.matched_owners),"matched_unverified_folders":len(entry.matched_folders),
                "matched_devices_complete":complete and not entry.match_devices_overflow and not entry.matched_folders,
                "matched_devices_overflow":entry.match_devices_overflow,
                "matched_current_devices":len(entry.matched_current),"matched_historical_devices":len(entry.matched_historical),
                "matched_latest_unverified_devices":len(entry.matched_latest_unverified),
                "rows":result,"matches":entry.matches,"page":page,"size":size,"first_page":first_page,"last_page":last_page,
                "retained_from":entry.offset+1 if entry.matches else 0,"older_evicted":entry.offset>0,
                "files":entry.scanned,"indexed_negatives":entry.indexed_negatives,"indexed_bypasses":entry.indexed_bypasses,"devices":entry.devices,"skipped":entry.skipped,"skipped_examples":list(entry.skipped_examples),"scan_error":entry.scan_error,
                "done":entry.done,"complete":complete,"more_scan":not entry.done,"expires_seconds":TTL_SECONDS,
                "duplicate_candidates":sum(len(v)>=2 for v in entry.duplicates.values()),
                "duplicate_complete":duplicate_complete,
                "duplicate_budget_reached":entry.dup_overflow,"owner_uncertain":entry.owner_uncertain,"vrf_uncertain":entry.vrf_uncertain}
