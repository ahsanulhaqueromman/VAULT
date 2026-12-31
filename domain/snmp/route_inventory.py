"""IP-FORWARD-MIB route evidence and strict configured-prefix extraction.

Configured BGP announcements are not learned BGP paths. Never infer routes
from an ACL, peer address, interface IP or an unrecognised command.
"""

import io
import ipaddress
import re
import shlex
from dataclasses import dataclass, field, replace

# RFC 4292; IANAipRouteProtocol.
MODERN_COUNT = "1.3.6.1.2.1.4.24.6.0"
LEGACY_COUNT = "1.3.6.1.2.1.4.24.3.0"
MODERN = ("1.3.6.1.2.1.4.24.7.1.7", "1.3.6.1.2.1.4.24.7.1.9", "1.3.6.1.2.1.4.24.7.1.17")
LEGACY = ("1.3.6.1.2.1.4.24.4.1.5", "1.3.6.1.2.1.4.24.4.1.7", "1.3.6.1.2.1.4.24.4.1.16")
PROTOCOLS = {
    1: "Other",
    2: "Connected",
    3: "Static",
    4: "ICMP",
    5: "EGP",
    6: "GGP",
    7: "Hello",
    8: "RIP",
    9: "IS-IS",
    10: "ES-IS",
    11: "Cisco IGRP",
    12: "BBN SPF IGP",
    13: "OSPF",
    14: "BGP",
    15: "IDPR",
    16: "EIGRP",
    17: "DVMRP",
}


@dataclass(frozen=True)
class RouteFact:
    prefix: str
    protocol: str
    context: str = ""
    interface: str = ""
    next_hop: str = ""
    description: str = ""
    route_key: str = ""
    details: dict = field(default_factory=dict)
    ownership: str = ""


def _ip(raw):
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def _net(addr, mask=None):
    try:
        if "/" not in addr and mask is None:
            return None
        if mask is not None and "/" in addr:
            return None
        result = ipaddress.ip_network(addr if mask is None else f"{addr}/{mask}", strict=False)
        # ipaddress also accepts inverse wildcard masks: a route requires a netmask.
        if mask is not None and "." in mask and (result.version != 4 or str(result.netmask) != mask):
            return None
        return result
    except (ValueError, TypeError):
        return None


def modern_index(suffix):
    values = list(map(int, suffix.split(".")))

    def address(pos, allow_empty=False):
        family, size = values[pos : pos + 2]
        octets = values[pos + 2 : pos + 2 + size]
        if len(octets) != size:
            raise ValueError("Truncated route index")
        if allow_empty and (family, size) == (0, 0):
            return None, pos + 2
        if (family, size) not in ((1, 4), (2, 16)):
            raise ValueError("Unsupported scoped route index")
        return ipaddress.ip_address(bytes(octets)), pos + 2 + size

    addr, pos = address(0)
    length = values[pos]
    policy_size = values[pos + 1]
    if not 0 <= length <= addr.max_prefixlen or not 2 <= policy_size <= 111:
        raise ValueError("Invalid route index")
    hop, end = address(pos + 2 + policy_size, True)
    if end != len(values):
        raise ValueError("Unexpected route index fields")
    net = ipaddress.ip_network((addr, length), strict=True)
    return str(net), str(hop) if hop is not None else ""


def legacy_index(suffix):
    values = list(map(int, suffix.split(".")))
    if len(values) != 13:
        raise ValueError("Invalid IPv4 route index")
    addr = ipaddress.IPv4Address(bytes(values[:4]))
    mask = ipaddress.IPv4Address(bytes(values[4:8]))
    net = _net(str(addr), str(mask))
    if net is None or net.network_address != addr:
        raise ValueError("Invalid IPv4 netmask")
    hop = ipaddress.IPv4Address(bytes(values[9:]))
    return str(net), "" if hop.is_unspecified else str(hop)


def parse_routes(tables, roots, context="", descriptions=None):
    """Only active RowStatus routes; missing or inconsistent columns are incomplete."""
    indices, protocols, states = (tables.get(root, {}) for root in roots)
    if set(indices) != set(protocols) or set(states) != set(protocols):
        raise ValueError("Incomplete routing table columns")
    rows = []
    for suffix, proto in protocols.items():
        if states[suffix] != 1:
            continue
        index = indices[suffix]
        if type(index) is not int or index < 0 or type(proto) is not int:
            raise ValueError("Invalid route evidence")
        prefix, hop = (modern_index if roots == MODERN else legacy_index)(suffix)
        interface, description = (descriptions or {}).get(index, ("", ""))
        rows.append(
            RouteFact(
                prefix, PROTOCOLS.get(proto, f"Protocol {proto}"), context, interface, hop, description, suffix
            )
        )
    return rows


def _words(line):
    if not any(c in line for c in ('"', "'", "\\")):
        return line.split()
    try:
        return shlex.split(line, comments=False)
    except ValueError:
        return []


def _fact(net, protocol, context="", hop="", interface="", desc=""):
    if net is None:
        return None
    # RouterOS uses address%interface for scoped IPv6 gateways. Split
    # before applying field limits so the full outgoing port is retained.
    if ":" in hop and "%" in hop:
        hop, _, scope = hop.partition("%")
        interface = interface or scope
    return RouteFact(str(net), protocol, context[:128], interface[:120], hop[:45], desc[:255])


def config_lines(text):
    """Rewind the verified payload for each pass without copying a list of lines."""
    if isinstance(text, bytes):
        with io.TextIOWrapper(io.BytesIO(text), encoding="utf-8-sig", errors="replace") as stream:
            yield from stream
    else:
        with io.StringIO(text, newline=None) as stream:
            yield from stream


def _logical_lines(text):
    pending = ""
    for number, raw in enumerate(config_lines(text), 1):
        raw = raw.rstrip()
        if not pending and raw.lstrip().startswith(("! ", "# ")):
            continue
        if len(raw) + len(pending) > 16384:
            raise ValueError("Oversized configuration line")
        if raw.endswith("\\"):
            pending += raw[:-1] + " "
            continue
        yield number, pending + raw
        pending = ""


def configured_routes(text):
    """Parse explicit route destinations and configured BGP network statements.

    Support common Cisco/VRP/Arista/Comware CLI, Junos set/hierarchical static,
    RouterOS export and FortiOS static/BGP blocks. Unrecognised records do not
    become fabricated routes. Backup evidence is never marked installed.
    """
    from domain.backups.secret_masking import mask_line

    bgp = False
    context = ""
    mt = ""
    forti = []
    entry = None
    junos = []
    local_as = family = ""
    for number, raw in _logical_lines(text):
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        w = _words(line)
        if not w:
            continue
        low = [x.lower() for x in w]
        cmd = low[0]

        def located(route):
            details = {"line": mask_line(line)[:1024], "number": number}
            if route.protocol == "BGP":
                details.update(local_as=local_as, family=family)
            return replace(route, details=details, route_key=str(number))

        fact = None
        # RouterOS export sections; only explicit destination/network.
        if line.startswith("/"):
            m = re.match(r"^(/(?:ip route|ipv6 route|routing bgp network))(?:\s+(.*))?$", line, re.I)
            if not m:
                mt = ""
                continue
            mt = m.group(1).lower()
            w = _words(m.group(2) or "")
            low = [x.lower() for x in w]
            if not w:
                continue
            cmd = low[0]
        if mt and cmd == "add":
            attrs = dict(t.split("=", 1) for t in w[1:] if "=" in t)
            if attrs.get("disabled") != "yes":
                key = "network" if mt == "/routing bgp network" else "dst-address"
                net = _net(attrs.get(key, ""))
                fact = _fact(
                    net,
                    "BGP" if key == "network" else "Static",
                    attrs.get("routing-table", ""),
                    _ip(attrs.get("gateway", "")),
                    desc=mask_line(attrs.get("comment", "")),
                )
            if fact:
                yield located(fact)
            continue
        # FortiOS config router static/static6 and BGP network/network6.
        if cmd == "config":
            forti.append(" ".join(low[1:]))
            continue
        if cmd == "edit" and forti:
            if forti[-1] in ("router static", "router static6", "network", "network6") and (
                forti[-1].startswith("router static") or "router bgp" in forti
            ):
                entry = {}
            continue
        if cmd == "set" and entry is not None and len(w) >= 3:
            if low[1] in ("dst", "dst6", "prefix", "prefix6"):
                destination_line, destination_number = line, number
            entry[low[1]] = w[2:]
            continue
        if cmd == "next" and entry is not None:
            protocol = "BGP" if "router bgp" in forti else "Static"
            values = entry.get("prefix6") or entry.get("prefix") or entry.get("dst") or entry.get("dst6") or []
            if values and entry.get("status", ["enable"])[0] != "disable":
                net = _net(values[0], values[1] if len(values) == 2 else None)
                fact = _fact(
                    net,
                    protocol,
                    "",
                    "" if "gateway" not in entry else _ip(entry["gateway"][0]),
                    " ".join(entry.get("device", [])),
                    mask_line(" ".join(entry.get("comment", []))),
                )
            entry = None
            if fact:
                line, number = destination_line, destination_number
                yield located(fact)
            continue
        if cmd == "end" and forti:
            forti.pop()
            entry = None
            continue
        if forti:
            continue
        # Junos set-format and explicit static route hierarchy.
        m = re.match(
            r"^set (?:routing-instances (\S+) )?routing-options (static|aggregate) route (\S+)(?:\s+next-hop (\S+))?",
            line,
            re.I,
        )
        if m:
            fact = _fact(
                _net(m.group(3).rstrip(";")),
                "Static" if m.group(2) == "static" else "Aggregate",
                m.group(1) or "",
                _ip(m.group(4) or ""),
            )
            if fact:
                yield located(fact)
            continue
        if line.startswith("}"):
            for _ in range(line.count("}")):
                if junos:
                    junos.pop()
            continue
        if re.fullmatch(r"[^{};]+\s*\{", line):
            label = line[:-1].strip()
            junos.append(label)
            if (
                label.startswith("route ")
                and "routing-options" in junos
                and ("static" in junos or "aggregate" in junos)
            ):
                vrf = ""
                if "routing-instances" in junos:
                    n = junos.index("routing-instances")
                    if len(junos) > n + 1:
                        vrf = junos[n + 1]
                fact = _fact(_net(label.split()[1]), "Static" if "static" in junos else "Aggregate", vrf)
                if fact:
                    yield located(fact)
            continue
        if junos:
            m = re.match(r"^route\s+(\S+)\s+next-hop\s+(\S+?);$", line)
            if m and "routing-options" in junos and "static" in junos:
                vrf = ""
                n = junos.index("routing-instances") if "routing-instances" in junos else -1
                if n >= 0 and len(junos) > n + 1:
                    vrf = junos[n + 1]
                fact = _fact(_net(m.group(1)), "Static", vrf, _ip(m.group(2)))
                if fact:
                    yield located(fact)
            continue
        # Cisco / Huawei / Comware-style BGP stanza with explicit network.
        if re.match(r"^(?:router\s+)?bgp\s+\d+\b", line, re.I):
            bgp = True
            context = ""
            local_as = w[-1]
            family = ""
            continue
        if bgp and (cmd in ("ospf", "ospfv3", "isis", "rip", "router", "interface")):
            bgp = False
            context = ""
        if bgp and (cmd == "address-family" or cmd in ("ipv4-family", "ipv6-family")):
            context = ""
            family = " ".join(w[1:]) if cmd == "address-family" else line
            for key in ("vrf", "vpn-instance"):
                if key in low and low.index(key) + 1 < len(w):
                    context = w[low.index(key) + 1]
            continue
        if bgp and cmd in ("exit-address-family", "exit", "quit", "end"):
            context = ""
            if cmd == "end" or (cmd in ("exit", "quit") and not raw[:1].isspace()):
                bgp = False
            continue
        if bgp and cmd == "vrf" and len(w) > 1:
            context = w[1]
            continue
        if bgp and cmd in ("network", "aggregate-address", "aggregate") and len(w) >= 2:
            mask = None
            if "/" not in w[1] and len(w) >= 3:
                if low[2] == "mask" and len(w) >= 4:
                    mask = w[3]
                elif low[2] != "route-map":
                    mask = w[2]
            fact = _fact(_net(w[1], mask), "BGP", context)
            if fact:
                yield located(fact)
            continue
        if not raw[:1].isspace() and cmd not in (
            "network",
            "address-family",
            "ipv4-family",
            "ipv6-family",
            "neighbor",
            "peer",
            "bgp",
        ):
            bgp = False
            context = ""
        if len(w) >= 3 and low[0] in ("ip", "ipv4", "ipv6") and low[1] in ("route", "route-static"):
            pos = 2
            vrf = ""
            if len(w) > pos + 1 and low[pos] in ("vrf", "vpn-instance"):
                vrf = w[pos + 1]
                pos += 2
            if len(w) <= pos:
                continue
            addr = w[pos]
            pos += 1
            mask = None
            if "/" not in addr and pos < len(w):
                mask = w[pos]
                pos += 1
            net = _net(addr, mask)
            if not net:
                continue
            if (low[0] == "ipv6") != (net.version == 6):
                continue
            # An address in a name/description is not the route's gateway.
            end = next((i for i in range(pos, len(low)) if low[i] in ("description", "name")), len(w))
            rest = w[pos:end]
            if not rest:
                continue
            hop = next((ip for token in rest if (ip := _ip(token))), "")
            interface = (
                rest[0]
                if rest
                and not _ip(rest[0])
                and rest[0].lower() not in ("vpn-instance", "vrf", "reject", "blackhole", "discard", "null0")
                else ""
            )
            description = mask_line(" ".join(w[end + 1 :]))
            fact = _fact(net, "Static", vrf, hop, interface, description)
            if fact:
                yield located(fact)
