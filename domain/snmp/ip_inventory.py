"""Same-poll IP-MIB assignments and IEEE link aggregation evidence."""
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address, ip_network, IPv4Address, IPv4Network, IPv6Address

from domain.snmp import mib

# RFC 4293 ipAddressTable, indexed by InetAddressType, length, address octets.
IP_INDEX = "1.3.6.1.2.1.4.34.1.3"
IP_TYPE = "1.3.6.1.2.1.4.34.1.4"
IP_PREFIX = "1.3.6.1.2.1.4.34.1.5"
PREFIX_ORIGIN = "1.3.6.1.2.1.4.32.1.5."
IP_STATUS = "1.3.6.1.2.1.4.34.1.7"
IP_ROW = "1.3.6.1.2.1.4.34.1.10"
V4_ADDR = "1.3.6.1.2.1.4.20.1.1"
V4_INDEX = "1.3.6.1.2.1.4.20.1.2"
V4_MASK = "1.3.6.1.2.1.4.20.1.3"
# RFC 2465 indexes the older IPv6 table by ipv6IfIndex, not IF-MIB ifIndex.
V6_LOWER = "1.3.6.1.2.1.55.1.5.1.3"
V6_PREFIX = "1.3.6.1.2.1.55.1.8.1.2"
V6_ANYCAST = "1.3.6.1.2.1.55.1.8.1.4"
V6_STATUS = "1.3.6.1.2.1.55.1.8.1.5"
IF_INDEX = "1.3.6.1.2.1.2.2.1.1."
ACTOR = "1.2.840.10006.300.43.1.2.1.1.21"
PARTNER = "1.2.840.10006.300.43.1.2.1.1.23"


@dataclass(frozen=True)
class AddressInventory:
    agent: str
    context: str
    source: str
    rows: tuple


def _address(suffix, tables):
    if IP_INDEX not in tables:
        if tables[V4_ADDR].get(suffix) != suffix:
            return None
        return IPv4Address(suffix)
    # Never promote anycast, broadcast, tentative, deprecated or invalid rows.
    for column in (IP_TYPE, IP_STATUS, IP_ROW):
        values = tables.get(column)
        if column == IP_ROW and not values:
            continue
        value = (values or {}).get(suffix)
        if type(value) is not int or value != 1:
            return None
    family, length, *octets = map(int, suffix.split("."))
    if len(octets) != length or (family, length) not in ((1, 4), (2, 16), (4, 20)):
        return None
    # IPv6z adds four scope octets. Ownership always comes from IP_INDEX.
    packed = bytes(octets)
    if family == 4:
        addr = IPv6Address(packed[:16])
        return addr if addr.is_link_local else None
    return ip_address(packed)


def _prefix(addr, index, suffix, tables):
    """Accept only an exact RFC 4293 RowPointer or a contiguous legacy mask."""
    try:
        if IP_INDEX not in tables:
            mask = tables.get(V4_MASK, {}).get(suffix)
            if not isinstance(mask, str):
                return None
            network = IPv4Network((addr, mask), strict=False)
            return network.prefixlen if str(network.netmask) == mask else None
        pointer = tables.get(IP_PREFIX, {}).get(suffix)
        if not isinstance(pointer, str):
            return None
        length = int(pointer.rsplit(".", 1)[-1])
        network = ip_network((addr, length), strict=False)
        family = 1 if addr.version == 4 else 2
        octets = ".".join(map(str, network.network_address.packed))
        if pointer == f"{PREFIX_ORIGIN}{index}.{family}.{len(addr.packed)}.{octets}.{length}":
            return length
    except (ValueError, TypeError, OverflowError):
        pass
    return None


def _usable(addr):
    if not addr or addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved:
        return False
    if addr.version == 4:
        return not addr.is_link_local and addr.packed[0] != 0
    return addr.ipv4_mapped is None


def assignments(ports, tables):
    indexes = tables.get(IP_INDEX, tables.get(V4_INDEX, {}))
    known = {p.index for p in ports}
    if len(known) != len(ports):
        return {}
    result = {}
    for suffix, index in indexes.items():
        if type(index) is not int or index not in known:
            continue
        try:
            addr = _address(suffix, tables)
        except (ValueError, TypeError, OverflowError):
            continue
        if _usable(addr):
            result[str(addr), index] = _prefix(addr, index, suffix, tables)
    return result


def legacy_ipv6(ports, tables):
    known = {p.index for p in ports}
    result = {}
    for suffix, status in tables[V6_STATUS].items():
        anycast = tables[V6_ANYCAST].get(suffix)
        if type(status) is not int or status != 1 or type(anycast) is not int or anycast != 2:
            continue
        key, _, octets = suffix.partition(".")
        lower = tables[V6_LOWER].get(key)
        if not isinstance(lower, str) or not lower.startswith(IF_INDEX):
            continue
        try:
            index = int(lower[len(IF_INDEX):])
            addr = IPv6Address(bytes(map(int, octets.split("."))))
        except (ValueError, OverflowError):
            continue
        if not _usable(addr) or index not in known:
            continue
        prefix = tables[V6_PREFIX].get(suffix)
        result[str(addr), index] = prefix if type(prefix) is int and 0 <= prefix <= 128 else None
    return result


def modern_coverage(tables, addresses):
    """Account for orphan columns too. Never replace a partially visible family with legacy data."""
    keys = {key for column in tables.values() for key in column}
    v4 = {k for k in keys if k.startswith("1.4.")}
    v6 = {k for k in keys if k.startswith(("2.16.", "4.20."))}
    if keys - v4 - v6:
        return {"ipv4": "partial", "ipv6": "partial"}, False
    result = {}
    for family, family_keys in (("ipv4", v4), ("ipv6", v6)):
        # Diagnostics retain device-reported unicast states, including duplicates.
        # An excluded or unjoinable key is never proof that an assignment went away.
        count = sum((":" in address) == (family == "ipv6") for address, _ in addresses)
        result[family] = ("empty" if not family_keys else
                          "full" if count == len(family_keys) else "partial")
    local_only = bool(v6) and all(link_local_index(k) or k.startswith("4.20.") for k in v6)
    return result, local_only


def legacy_coverage(tables, addresses, family, unavailable):
    """A clean empty walk does not establish support or prove that the family is unused."""
    if family == "ipv4":
        required, optional = (V4_INDEX, V4_ADDR), V4_MASK
    else:
        required, optional = (V6_STATUS, V6_ANYCAST), V6_PREFIX
    keys = set(tables[optional]).union(*(tables[root] for root in required))
    if keys:
        return "full" if len(addresses) == len(keys) else "partial"
    return "unsupported" if all(root in unavailable for root in required) else "empty"


def _state(port):
    if port.admin_status == "down":
        return "admin-down"
    if port.oper_status in ("down", "lowerLayerDown"):
        return "down"
    if port.admin_status == port.oper_status == "up":
        return "up"
    return "unknown"


def _lacp(actor, partner):
    # SNMP BITS uses MSB first. Require aggregation and synchronization on
    # both ends, neither defaulted nor expired, and at least one active actor.
    if not all(isinstance(v, bytes) and len(v) == 1 for v in (actor, partner)):
        return "unknown"
    a, b = actor[0], partner[0]
    if not ((a | b) & 0x80) or any((v & 0x33) != 0x30 for v in (a, b)):
        return "unconfirmed"
    return "forwarding" if (a & b & 0x0c) == 0x0c else "synchronized"


ADDRESS_STATES = {1:"preferred", 2:"deprecated", 3:"invalid", 4:"inaccessible", 5:"unknown",
                  6:"tentative", 7:"duplicate", 8:"optimistic"}


def address_diagnostics(ports, tables):
    """Read device-reported unicast address status, including actual DAD failures.

    These rows are evidence of assignment, not necessarily usable addresses.
    An anycast row is excluded, as it cannot establish a unicast conflict.
    """
    known = {p.index for p in ports}
    result = {}
    for suffix, index in tables.get(IP_INDEX, {}).items():
        status = tables.get(IP_STATUS, {}).get(suffix)
        if type(index) is not int or index not in known or type(status) is not int or status not in ADDRESS_STATES:
            continue
        if tables.get(IP_TYPE, {}).get(suffix) != 1:
            continue
        row_status = tables.get(IP_ROW, {})
        if row_status and row_status.get(suffix) != 1 and status != 7:
            continue
        try:
            family, length, *octets = map(int, suffix.split("."))
            if len(octets) != length or (family, length) not in ((1,4),(2,16),(4,20)):
                continue
            packed = bytes(octets)
            addr = IPv6Address(packed[:16]) if family == 4 else ip_address(packed)
            if family == 4 and not addr.is_link_local:
                continue
            if _usable(addr):
                key = (str(addr), index)
                # If conflicting scoped rows collapse to the same interface, preserve
                # explicit duplicate evidence instead of masking it with a preferred row.
                value = ADDRESS_STATES[status]
                if key not in result or value == "duplicate":
                    result[key] = (_prefix(addr,index,suffix,tables),value)
        except (ValueError,TypeError,OverflowError):
            continue
    return result


def link_local_index(key):
    """An unscoped IPv6 index within fe80::/10."""
    try:
        return key.startswith("2.16.254.") and 128 <= int(key.split(".", 4)[3]) <= 191
    except ValueError:
        return False


def inventory(ports, addresses, agent, context, source, stack, lag, legacy_v6=None, address_states=None,
              legacy_v4=None):
    """Only the IP-MIB ifIndex owns the address. Members are supporting evidence."""
    by_index = {p.index: p for p in mib.attach_interface_hierarchy(ports, stack)}
    members = defaultdict(list)
    attached = lag.get(mib.OID_LAG_ATTACHED_AGG_ID, {})
    # An independent stack edge can corroborate or contradict an attachment.
    possible = defaultdict(set)
    for suffix, state in stack.items():
        if type(state) is int and state == 1 and suffix.count(".") == 1:
            hi, lo = suffix.split(".")
            if hi.isdecimal() and lo.isdecimal() and int(hi) in by_index and mib._is_aggregate(by_index[int(hi)]):
                possible[int(lo)].add(int(hi))
    for port in by_index.values():
        if not port.is_physical:
            continue
        key = str(port.index)
        parent = attached.get(key)
        reported = key in attached
        if reported:
            if type(parent) is not int or parent not in by_index or not mib._is_aggregate(by_index[parent]):
                continue
            if possible[port.index] - {parent}:
                continue
        elif port.parent_relation == "member" and not attached:
            parent = port.parent_index
        else:
            continue
        lacp = _lacp(lag.get(ACTOR, {}).get(key), lag.get(PARTNER, {}).get(key)) if reported else "unknown"
        if _state(port) != "up" or _state(by_index[parent]) != "up":
            lacp = "unconfirmed" if lacp != "unknown" else lacp
        members[parent].append({"name": port.name, "index": port.index, "state": _state(port),
                                "lacp": lacp, "source": "LAG-MIB" if reported else "ifStack"})
    rows = []
    for (address, index), prefix in addresses.items():
        port = by_index[index]
        parent = by_index.get(port.parent_index) if port.parent_relation == "subinterface" else None
        aggregate = port if mib._is_aggregate(port) else None
        if parent and mib._is_aggregate(parent):
            aggregate = parent
        group = members[aggregate.index] if aggregate else []
        rows.append(dict(address=address, prefix_length=prefix, if_index=index,
                         address_status=(address_states or {}).get((address,index), "unknown"),
                         source=("ipv6AddrTable" if legacy_v6 and (address, index) in legacy_v6 else
                                 "ipAddrTable" if legacy_v4 and (address, index) in legacy_v4 else source),
                         interface=port.name, state=_state(port),
                         description=port.alias or (port.descr if port.descr != port.name else ""),
                         aggregate=aggregate.name if aggregate else "", member_count=len(group),
                         members=group[:64]))
    return AddressInventory(agent, context, source, tuple(rows))
