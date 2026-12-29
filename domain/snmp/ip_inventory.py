"""Same-poll IP-MIB assignments and IEEE link aggregation evidence."""
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address, IPv4Address

from domain.snmp import mib

# RFC 4293 ipAddressTable, indexed by InetAddressType, length, address octets.
IP_INDEX = "1.3.6.1.2.1.4.34.1.3"
IP_TYPE = "1.3.6.1.2.1.4.34.1.4"
IP_STATUS = "1.3.6.1.2.1.4.34.1.7"
IP_ROW = "1.3.6.1.2.1.4.34.1.10"
V4_ADDR = "1.3.6.1.2.1.4.20.1.1"
V4_INDEX = "1.3.6.1.2.1.4.20.1.2"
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
    if (family, length) not in ((1, 4), (2, 16)) or len(octets) != length:
        return None
    return ip_address(bytes(octets))


def assignments(ports, tables):
    indexes = tables.get(IP_INDEX, tables.get(V4_INDEX, {}))
    by_index = {p.index: p for p in ports}
    if len(by_index) != len(ports):
        return {}
    result = {}
    for suffix, index in indexes.items():
        if type(index) is not int or index not in by_index:
            continue
        try:
            addr = _address(suffix, tables)
        except (ValueError, TypeError, OverflowError):
            continue
        if (not addr or addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local
                or (addr.version == 4 and (addr.is_reserved or addr.packed[0] == 0))
                or (addr.version == 6 and (addr.ipv4_mapped or addr.is_reserved))):
            continue
        result[str(addr)] = index
    return result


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


def inventory(ports, addresses, agent, context, source, stack, lag):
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
    for address, index in addresses.items():
        port = by_index[index]
        parent = by_index.get(port.parent_index) if port.parent_relation == "subinterface" else None
        aggregate = port if mib._is_aggregate(port) else None
        if parent and mib._is_aggregate(parent):
            aggregate = parent
        group = members[aggregate.index] if aggregate else []
        rows.append(dict(address=address, if_index=index, interface=port.name, state=_state(port),
                         description=port.alias or (port.descr if port.descr != port.name else ""),
                         aggregate=aggregate.name if aggregate else "", member_count=len(group),
                         members=group[:64]))
    return AddressInventory(agent, context, source, tuple(rows))
