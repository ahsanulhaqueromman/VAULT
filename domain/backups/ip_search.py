"""Network-aware search of saved text configurations. No I/O or device queries."""
from dataclasses import dataclass
import hashlib
import ipaddress
import re
import shlex

from domain.shared.errors import ValidationError

_TOKEN = re.compile(r"(?<![\w.:%-])(?:[0-9A-Fa-f:.]+(?:/\d{1,3})?)(?![\w.:%-])")
_IF = re.compile(r"^interface\s+(\S+)(?:\s.*)?$", re.I)
_ADDRESS = re.compile(r"^(?:ip|ipv4|ipv6)\s+address\s+(\S+)(?:\s+(\S+))?", re.I)
_VRF = re.compile(r"^(?:ip\s+vrf\s+forwarding|vrf\s+forwarding|ip\s+binding\s+vpn-instance|vrf)\s+(\S+)", re.I)
_VLAN = re.compile(r"^(?:encapsulation\s+dot1q|dot1q\s+termination\s+vid|vlan-type\s+dot1q)\s+(\d+)(?:\s|$)", re.I)
_ROUTE = re.compile(r"^(?:ip(?:v4|v6)?\s+route(?:-static)?\b|set\s+(?:routing-options|routing-instances\s+\S+\s+routing-options)\s+static\s+route\b|set\s+(?:dst|gateway)\b)", re.I)
_ACL = re.compile(r"^(?:(?:ip|ipv6)\s+access-list|access-list|acl\b|(?:rule\s+\d+\s+)?(?:permit|deny)\b|set\s+firewall\b)", re.I)


@dataclass(frozen=True)
class Query:
    text: str
    relation: str
    address: object = None
    network: object = None
    suffix: tuple = ()
    requested_host: object = None
    partial_octets: bool = False
    include_covering: bool = False


def parse_query(text, relation="exact"):
    text = str(text or "").strip()
    if not text or len(text) > 80 or "%" in text or relation not in ("exact", "contained", "overlap", "auto", "direct"):
        raise ValidationError("Enter a valid IP address, subnet or partial IP")
    # Both UI modes preserve the typed host and octet shorthand.
    preserve_input = relation in ("direct", "auto")
    try:
        if "/" in text:
            if preserve_input:
                iface=ipaddress.ip_interface(text)
                return Query(str(iface),relation,network=iface.network,requested_host=iface.ip)
            net = ipaddress.ip_network(text, strict=False)
            return Query(str(net), relation, network=net)
        # UI searches accept octet-boundary shorthand. Unmarked 2/3 octets
        # match either side. A trailing dot explicitly chooses prefix, a
        # leading dot chooses suffix. Legacy explicit match modes still parse
        # the unmarked/trailing shorthand as an IPv4 CIDR prefix.
        leading = text.startswith(".") and preserve_input
        trailing = text.endswith(".")
        shorthand = text[1:] if leading else text[:-1] if trailing else text
        if re.fullmatch(r"(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){0,2}", shorthand):
            octets = shorthand.split(".")
            vals = tuple(map(int, octets))
            if any(v > 255 for v in vals) or (leading and len(vals)==1):
                raise ValueError("IPv4 octet out of range")
            net = None if leading else ipaddress.IPv4Network(".".join(octets + ["0"] * (4-len(octets))) + f"/{8*len(octets)}")
            suffix = vals if preserve_input and (leading or (not trailing and len(vals)>1)) else ()
            return Query(text if suffix else str(net), relation, network=net, suffix=suffix,partial_octets=True)
        addr = ipaddress.ip_address(text)
        return Query(str(addr), relation, address=addr)
    except ValueError as exc:
        raise ValidationError("Enter a valid IP address, subnet or partial IP") from exc


def line_digest(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _address(token, mask=None, wildcard=False):
    token = token.strip(';"')
    if "%" in token:
        return None
    try:
        if "/" in token:
            obj = ipaddress.ip_interface(token)
            return (obj.ip, obj.network)
        addr = ipaddress.ip_address(token)
        if mask is not None:
            mask = mask.strip(';"')
            if wildcard:
                if addr.version != 4:
                    return None
                mask = str(ipaddress.IPv4Address((2**32-1) ^ int(ipaddress.IPv4Address(mask))))
            return addr, ipaddress.ip_network(f"{addr}/{mask}", strict=False)
        return addr, None
    except ValueError:
        return None


def _vlan(value):
    return value if str(value).isdigit() and 1 <= int(value) <= 4094 else None


@dataclass
class _Interface:
    name: str
    vrf: str = "default"
    vlan: str = None
    disabled: bool = False
    vrf_observed: bool = False

    def set_vrf(self, value):
        if self.vrf_observed and self.vrf != value:
            self.vrf = "unknown"
        elif not self.vrf_observed:
            self.vrf = value
        self.vrf_observed = True

    def set_vlan(self, value):
        value = _vlan(value)
        if value is not None:
            if self.vlan is None:
                self.vlan = value
            elif self.vlan != value:
                self.vlan = ""  # conflicting/multiple VLAN evidence, not a guessed single VLAN


def _commands(lines):
    i = 0
    while i < len(lines):
        start = i
        parts = [lines[i]]
        while parts[-1].rstrip().endswith("\\") and i + 1 < len(lines):
            parts[-1] = parts[-1].rstrip()[:-1]
            i += 1
            parts.append(lines[i])
        yield start + 1, i + 1, " ".join(parts).strip()
        i += 1


def _line_for(lines, start, end, token):
    for n in range(start,end+1):
        if token in lines[n-1]:
            return n
    return start


def _attrs(text):
    try:
        return dict(t.split("=",1) for t in shlex.split(text) if "=" in t)
    except ValueError:
        return {}


def _record(address, network, line, token, kind, meta=None, disabled=False):
    return {"address_obj":address,"network_obj":network,"line":line,"token":token,
            "kind":kind,"meta":meta,"disabled":disabled}


def _classify(lines):
    """Two passes: collect explicit interface/VRF metadata before labelling matches.

    Vendor syntax not explicitly supported stays a reference, never an assigned address.
    """
    commands=list(_commands(lines))
    metas={}
    assignments={}
    consumed=set()
    command_kinds={}
    cli=None
    acl=False
    router_static=False
    bgp=False
    mt_section=""
    mt_vrf_all=False
    forti_stack=[]
    forti_meta=None
    forti_vdom={}
    forti_vrf={}
    junos_stack=[]
    junos_vrf={}

    def interface(family,name):
        key=(family,name)
        if key not in metas:
            meta=_Interface(name,vrf="unknown" if family=="forti" else "default")
            m=re.fullmatch(r"(?:Vlanif|Vlan|irb\.)\s*(\d+)",name,re.I)
            if m:
                meta.set_vlan(m.group(1))
            metas[key]=meta
        return metas[key]

    def assigned(start,end,token,meta,mask=None,disabled=False):
        parsed=_address(token,mask)
        if not parsed or meta is None:
            return
        n=_line_for(lines,start,end,token)
        assignments.setdefault(n,[]).append(_record(*parsed,n,token,"assigned",meta,disabled))
        consumed.update(range(start,end+1))

    for start,end,line in commands:
        if not line:
            continue
        low=line.lower()
        # RouterOS export sections and explicit add commands.
        if line.startswith("/"):
            m=re.match(r"^(/(?:ip\s+(?:address|route|vrf)|ipv6\s+(?:address|route)|interface\s+vlan))(?:\s+(.*))?$",line,re.I)
            if m:
                mt_section=m.group(1).lower()
                line=m.group(2) or ""
                low=line.lower()
            else:
                mt_section=""
                continue
        if mt_section and low.startswith("add "):
            attrs=_attrs(line)
            if mt_section=="/interface vlan" and attrs.get("name"):
                interface("mt",attrs["name"]).set_vlan(attrs.get("vlan-id"))
            elif mt_section=="/ip vrf" and attrs.get("name"):
                for name in attrs.get("interfaces","").split(","):
                    if name=="all" and attrs["name"]!="main":
                        mt_vrf_all=True
                    elif name and name!="all":
                        interface("mt",name).set_vrf("default" if attrs["name"]=="main" else attrs["name"])
            elif mt_section in ("/ip address","/ipv6 address") and attrs.get("address") and attrs.get("interface"):
                assigned(start,end,attrs["address"],interface("mt",attrs["interface"]),disabled=attrs.get("disabled")=="yes")
            elif mt_section in ("/ip route","/ipv6 route"):
                command_kinds[start]="route"
            continue

        # Junos set-format: explicit interface/unit, VLAN and routing-instance binding.
        match=re.match(r"^set interfaces (\S+) unit (\d+) family (?:inet|inet6) address (\S+)",line,re.I)
        if match:
            name=f"{match.group(1)}.{match.group(2)}"
            assigned(start,end,match.group(3),interface("junos",name))
            continue
        match=re.match(r"^set interfaces (\S+) unit (\d+) vlan-id (\d+)",line,re.I)
        if match:
            interface("junos",f"{match.group(1)}.{match.group(2)}").set_vlan(match.group(3))
            continue
        match=re.match(r"^set routing-instances (\S+) interface (\S+)",line,re.I)
        if match:
            junos_vrf.setdefault(match.group(2),set()).add(match.group(1))
            continue

        # FortiOS config system interface/edit blocks; don't label set ip elsewhere.
        if low.startswith("config "):
            forti_stack.append(low[7:])
            continue
        if low=="end":
            if forti_stack:
                forti_stack.pop()
            if not forti_stack:
                forti_meta=None
            continue
        if forti_stack and low.startswith("edit ") and forti_stack[-1]=="system interface":
            try:
                name=shlex.split(line)[1]
            except (ValueError,IndexError):
                name=""
            forti_meta=interface("forti",name) if name else None
            continue
        if low=="next" and forti_stack:
            forti_meta=None
            continue
        if forti_meta is not None and "system interface" in forti_stack:
            m=re.match(r"^set (?:ip|ip6-address) (\S+)(?:\s+(\S+))?",line,re.I)
            if m:
                mask=m.group(2) if m.group(2) and m.group(2)[0].isdigit() else None
                assigned(start,end,m.group(1),forti_meta,mask)
                continue
            m=re.match(r"^set vlanid (\d+)",line,re.I)
            if m:
                forti_meta.set_vlan(m.group(1))
            m=re.match(r'^set vdom "?([^"\s]+)',line,re.I)
            if m:
                forti_vdom[forti_meta.name]=m.group(1)
            m=re.match(r"^set vrf (\d+)",line,re.I)
            if m:
                forti_vrf[forti_meta.name]=m.group(1)
            if low=="set status down":
                forti_meta.disabled=True
            continue
        if any(x.startswith("router static") for x in forti_stack):
            command_kinds[start]="route"

        # Junos hierarchical braces. Only an explicit interfaces/unit/family
        # address in an active block is treated as interface configuration.
        if low.startswith("}"):
            for _ in range(line.count("}")):
                if junos_stack:
                    junos_stack.pop()
            continue
        labels=[x[0] for x in junos_stack]
        active=not any(x[1] for x in junos_stack) and not low.startswith("inactive:")
        if "interfaces" in labels and active:
            idx=labels.index("interfaces")
            if len(labels)>idx+2 and labels[idx+2].startswith("unit "):
                meta=interface("junos",labels[idx+1]+"."+labels[idx+2].split()[1])
                m=re.match(r"^vlan-id (\d+);",line,re.I)
                if m:
                    meta.set_vlan(m.group(1))
                m=re.match(r"^address (\S+?)(?:;|\s*\{)",line,re.I)
                if m and any(x in ("family inet","family inet6") for x in labels):
                    assigned(start,end,m.group(1),meta)
        if "routing-instances" in labels and active:
            idx=labels.index("routing-instances")
            m=re.match(r"^interface (\S+);",line,re.I)
            if m and len(labels)>idx+1:
                junos_vrf.setdefault(m.group(1),set()).add(labels[idx+1])
        if re.fullmatch(r"(?:inactive:\s*)?[^{};]+\s*\{",line):
            label=line[:-1].strip()
            inactive=label.startswith("inactive:")
            if inactive:
                label=label[len("inactive:"):].strip()
            junos_stack.append((" ".join(label.split()),inactive))
            continue

        # Cisco IOS/XE/XR/NX-OS and Huawei VRP interface command blocks.
        if line.startswith(("!","#")):
            cli=None;acl=False;router_static=False;bgp=False
            continue
        m=_IF.match(line)
        if m and not line.endswith(";"):
            cli=interface("cli",m.group(1));acl=False;router_static=False;bgp=False
            continue
        indented=bool(lines[start-1] and lines[start-1][0].isspace())
        if not indented:
            cli=None
            acl=bool(re.match(r"^(?:ip\s+access-list|ipv6\s+access-list|acl\b)",line,re.I))
            router_static=low=="router static"
            bgp=bool(re.match(r"^(?:router\s+)?bgp\s+[0-9]",line,re.I))
        if acl:
            command_kinds[start]="acl"
        if router_static:
            command_kinds[start]="route"
        if bgp and low.startswith("network "):
            command_kinds[start]="bgp_network"
        if cli is not None:
            m=_ADDRESS.match(line)
            if m:
                mask=m.group(2) if m.group(2) and m.group(2)[0].isdigit() and "/" not in m.group(1) else None
                assigned(start,end,m.group(1),cli,mask)
                continue
            m=_VRF.match(line)
            if m:
                cli.set_vrf(m.group(1))
            m=_VLAN.match(line)
            if m:
                cli.set_vlan(m.group(1))
            if low=="shutdown":
                cli.disabled=True

    for (family,name),meta in metas.items():
        if family=="junos" and name in junos_vrf:
            choices=junos_vrf[name]
            meta.vrf=next(iter(choices)) if len(choices)==1 else "unknown"
            meta.vrf_observed=True
        elif family=="forti":
            vdom=forti_vdom.get(name)
            meta.vrf=f"{vdom}:{forti_vrf.get(name,'0')}" if vdom else "unknown"
            meta.vrf_observed=bool(vdom)
        elif family=="mt" and mt_vrf_all and meta.vrf=="default":
            meta.vrf="unknown"
    return commands,assignments,consumed,command_kinds


def _references(lines,start,end,command,kind):
    seen=set()
    tokens=list(_TOKEN.finditer(command))
    skip=set()
    # BGP advertisement (Cisco explicit mask, or Huawei VRP network in
    # an observed BGP block). The mask is evidence of a referenced network,
    # not an address of its own. Unrecognized forms remain references.
    if kind=="bgp_network" or re.match(r"^network\s+\S+\s+mask\s+",command,re.I):
        m=re.match(r"^network\s+(\S+)\s+(?:mask\s+)?(\S+)",command,re.I)
        if m:
            addr=_address(m.group(1))
            parsed=_address(m.group(1),m.group(2))
            if addr and addr[0].version==4 and addr[1] is None and parsed and parsed[1] is not None:
                yield _record(*parsed,_line_for(lines,start,end,m.group(1)),m.group(1),"reference")
                for i,token in enumerate(tokens):
                    if token.span()==m.span(1) or token.span()==m.span(2):
                        skip.add(i)
        kind="reference"
    # Interpret a destination mask only on route/ACL commands; do not report
    # masks as hosts. Non-contiguous ACL wildcard is never a CIDR network.
    if kind in ("route","acl") and tokens:
        for i,m in enumerate(tokens[:-1]):
            first=_address(m.group())
            nxt=tokens[i+1]
            gap=command[m.end():nxt.start()]
            if not first or first[0].version!=4 or first[1] is not None or not gap.isspace():
                continue
            mask=nxt.group()
            if mask.count(".")!=3 and not (kind=="route" and mask.isdecimal() and 0<=int(mask)<=32):
                continue
            parsed=_address(m.group(),mask,wildcard=(kind=="acl"))
            # Only a recognised route/ACL operand pair, not a random dotted token.
            if parsed:
                yield _record(*parsed,_line_for(lines,start,end,m.group()),m.group(),kind)
                skip.add(i);skip.add(i+1)
                if kind=="route":
                    break
    for i,m in enumerate(tokens):
        if i in skip:
            continue
        tok=m.group()
        parsed=_address(tok)
        if not parsed:
            continue
        key=(str(parsed[0]),str(parsed[1]),_line_for(lines,start,end,tok))
        if key in seen:
            continue
        seen.add(key)
        yield _record(*parsed,key[2],tok,kind)


def _matches_suffix(query, addr):
    return bool(query.suffix and addr.version==4 and tuple(addr.packed[-len(query.suffix):])==query.suffix)


def matches_host(query, addr):
    """Actual address membership only (never overlap), for duplicate candidates."""
    if query.address is not None:
        return addr==query.address
    return _matches_suffix(query,addr) or (query.network is not None and addr.version==query.network.version and addr in query.network)


def _relation(query,record):
    addr,net=record["address_obj"],record["network_obj"]
    if query.partial_octets:
        # Shorthand is address-series discovery, not CIDR overlap analysis.
        # Match the actual parsed address (a network statement's actual base,
        # or an assigned host/reference), never a different containing subnet.
        prefix = (query.network is not None and addr.version == query.network.version
                  and addr in query.network)
        suffix = _matches_suffix(query, addr)
        if prefix and suffix:
            return "IPv4 prefix and suffix"
        if prefix:
            return "IPv4 prefix"
        if suffix:
            return "IPv4 suffix"
        return None
    covering = net is not None and (query.relation in ("overlap","auto")
                                     or (query.include_covering and net.prefixlen > 0))
    if query.address is not None:
        if addr==query.address:
            return "exact network address" if record["kind"]!="assigned" and net is not None and net.prefixlen<net.max_prefixlen else "exact host"
        if covering and query.address.version==net.version and query.address in net:
            return "network contains query" if query.relation=="overlap" else "network contains IP"
        return None
    q=query.network
    if query.requested_host is not None and addr==query.requested_host and record["kind"]=="assigned":
        return "exact assigned host/prefix" if net==q else "exact assigned host, different prefix"
    if _matches_suffix(query, addr):
        if q is not None and addr in q:
            return "IPv4 prefix and suffix"
        return "IPv4 suffix"
    if q is None or addr.version!=q.version:
        return None
    if query.requested_host is not None and record["kind"]=="assigned" and addr in q:
        return "host in searched block"
    if net==q:
        return "exact network"
    if query.relation=="exact":
        return "exact host" if q.prefixlen==q.max_prefixlen and addr in q and net is None else None
    if net is not None and net.subnet_of(q):
        return "network within query"
    if (record["kind"]=="assigned" or net is None) and addr in q:
        return "host within query"
    if covering and net.overlaps(q):
        return "network contains query" if q.subnet_of(net) else "network overlap"
    return None


# Bounded query-independent facts, used only as a conservative negative filter.
# The original parser remains the authority for displayed/duplicate evidence.
MAX_CANDIDATE_CHARS=2*1024*1024
MAX_CANDIDATE_FACTS=25000


def _records(lines):
    commands,assigned,consumed,kinds=_classify(lines)
    for start,end,command in commands:
        if any(n in consumed for n in range(start,end+1)):
            for n in range(start,end+1):
                yield from assigned.get(n,())
            continue
        kind=kinds.get(start) or ("route" if _ROUTE.match(command) else "acl" if _ACL.match(command) else "reference")
        yield from _references(lines,start,end,command,kind)


def _candidate(record):
    addr,net=record["address_obj"],record["network_obj"]
    return (addr.version,int(addr),net.prefixlen if net is not None else -1,record["kind"]=="assigned")


def candidate_facts(text):
    if len(text)>MAX_CANDIDATE_CHARS:
        return None
    facts=set()
    for record in _records(text.split("\n")):
        facts.add(_candidate(record))
        if len(facts)>MAX_CANDIDATE_FACTS:
            return None
    return tuple(sorted(facts))


def candidate_may_match(query,facts):
    """Return True for any possible match; invalid evidence must raise, not skip."""
    for fact in facts:
        if not isinstance(fact,(list,tuple)) or len(fact)!=4:
            raise ValueError("Invalid IP candidate fact")
        version,number,prefix,assigned=fact
        if type(version) is not int or version not in (4,6) or type(number) is not int or type(prefix) is not int or type(assigned) is not bool:
            raise ValueError("Invalid IP candidate types")
        maximum=32 if version==4 else 128
        if not 0<=number<2**maximum or not -1<=prefix<=maximum:
            raise ValueError("Invalid IP candidate range")
        addr=(ipaddress.IPv4Address if version==4 else ipaddress.IPv6Address)(number)
        net=ipaddress.ip_network((addr,prefix),strict=False) if prefix>=0 else None
        if _relation(query,{"address_obj":addr,"network_obj":net,"kind":"assigned" if assigned else "reference"}):
            return True
    return False


def find_matches(text,query,*,on_candidates=None):
    lines=text.split("\n")
    facts=set() if on_candidates is not None and len(text)<=MAX_CANDIDATE_CHARS else None

    def result(record):
        relation=_relation(query,record)
        if relation is None:
            return None
        n=record["line"];raw=lines[n-1];meta=record["meta"]
        preview=raw.rstrip()
        if len(preview)>300:
            pos=max(0,preview.find(record["token"])-80)
            preview=("…" if pos else "")+preview[pos:pos+300]+("…" if pos+300<len(preview) else "")
        return {"line":n,"text":preview,"digest":line_digest(raw),"token":record["token"],
                "address":str(record["address_obj"]),"network":str(record["network_obj"]) if record["network_obj"] else None,
                "kind":record["kind"],"relation":relation,"interface":meta.name if meta else None,
                "vlan":meta.vlan or None if meta else None,"vrf":meta.vrf if meta else None,
                "vrf_source":("unknown/ambiguous" if meta.vrf=="unknown" else
                              "explicit configuration" if meta.vrf_observed else "implicit vendor default") if meta else None,
                "disabled":record["disabled"] or (meta.disabled if meta else False)}
    for record in _records(lines):
        if facts is not None:
            facts.add(_candidate(record))
            if len(facts)>MAX_CANDIDATE_FACTS:
                facts=None
        match=result(record)
        if match:
            yield match
    # Only completed parser coverage is eligible for a negative index. A paused
    # or abandoned search, oversize file or failed parse never persists partial facts.
    if facts is not None:
        on_candidates(tuple(sorted(facts)))


def duplicate_address(row):
    """Configured unicast host eligible for duplicate evidence, even if scope unknown."""
    if row["kind"]!="assigned" or row["disabled"] or not row["interface"]:
        return None
    addr=ipaddress.ip_address(row["address"])
    if addr.is_link_local or addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        return None
    return addr


def duplicate_key(row):
    """Never group unknown VRFs, routes/ACL references or special addresses."""
    addr=duplicate_address(row)
    if addr is None or row["vrf"] in (None,"unknown",""):
        return None
    return (str(addr),row["vrf"])
