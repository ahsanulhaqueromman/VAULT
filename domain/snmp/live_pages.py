"""Deterministic, read-only query over one immutable live-interface snapshot."""
from dataclasses import dataclass
import re

from domain.devices.rules import PAGE_SIZES
from domain.shared.errors import ValidationError

FILTERS = {"all", "physical", "logical", "optical", "up", "down", "other"}
SORTS = {"", "interface", "description", "status", "protocol", "speed", "tx", "rx"}
STATES = {"up", "down", "testing", "unknown", "dormant", "notPresent", "lowerLayerDown"}


def _state(value):
    return value if value in STATES else "unknown"


def _display(value):
    return "down" if value == "lowerLayerDown" else _state(value)


def _source_key(source):
    return "".join(source.casefold().split()) if isinstance(source, str) else ""


def _independent(value, source):
    key = _source_key(source)
    # IF-MIB admin/oper state is common evidence, not a second PHY/protocol reading.
    return bool(key and value in STATES and not any(
        token in key for token in ("if-mib", "ifoperstatus", "ifadminstatus")))


def _has_protocol(row):
    if not _independent(row.protocol_status, row.protocol_status_source):
        return False
    # Separate evidence is mandatory if both measurements are available.
    return not (_independent(row.link_status, row.link_status_source) and
                _source_key(row.protocol_status_source) == _source_key(row.link_status_source))


def protocol(row):
    return _display(row.protocol_status) if _has_protocol(row) else None


def status(row):
    value = _display(row.link_status) if _independent(row.link_status, row.link_status_source) else _display(row.oper_status)
    if row.admin_status == "down":
        return "*down"
    return value


def _group(row):
    state = status(row)
    return state if state in ("up", "down") else "other"


def physical_counts(rows):
    """Use the same admin/oper precedence as the live table and filters."""
    total = up = other = 0
    for row in rows:
        if row.is_physical:
            group = _group(row)
            total += 1
            up += int(group == "up")
            other += int(group == "other")
    return total, up, other


def _natural(value):
    return tuple((1, int(part)) if part.isdecimal() else (0, part.casefold())
                 for part in re.split(r"(\d+)", str(value)))


def validate_query(page=1, size=10, filter_key="all", query="", sort="", direction="asc"):
    try:
        page, size = int(page), int(size)
    except (ValueError, TypeError):
        raise ValidationError("Invalid SNMP page")
    if page < 1 or size not in PAGE_SIZES or filter_key not in FILTERS or sort not in SORTS or direction not in ("asc", "desc"):
        raise ValidationError("Invalid SNMP page, filter or sort")
    if not isinstance(query, str) or len(query) > 160:
        raise ValidationError("SNMP port search is too long")
    return page, size, filter_key, query.strip().casefold(), sort, direction


@dataclass(eq=False)
class _Node:
    row: object
    parent: object = None
    children: object = None
    depth: int = 0

    def __post_init__(self):
        self.children = []


def _sort_value(node, key):
    row = node.row
    if key == "interface":
        return _natural(row.name)
    if key == "description":
        return _natural(row.alias) if row.alias else None
    if key == "status":
        value = status(row)
        return None if value == "unknown" else _natural(value)
    if key == "protocol":
        value = protocol(row)
        return None if value in (None, "unknown") else _natural(value)
    if key == "speed":
        return row.speed_mbps or None
    if key == "tx":
        return row.tx_power_dbm
    if key == "rx":
        return row.rx_power_dbm


def _ordered(rows, sort, direction):
    nodes = [_Node(row) for row in rows]
    by_index = {}
    duplicate = set()
    for node in nodes:
        index = node.row.index
        if not isinstance(index, int) or index <= 0:
            continue
        if index in by_index:
            duplicate.add(index)
        by_index[index] = node
    for node in nodes:
        row = node.row
        parent = by_index.get(row.parent_index)
        if parent is None or parent is node or row.index in duplicate or row.parent_index in duplicate:
            continue
        if ((row.parent_source == "IF-MIB ifStackStatus" and row.parent_relation in ("member", "subinterface"))
                or (row.parent_source == "IEEE8023-LAG-MIB dot3adAggPortAttachedAggID" and row.parent_relation == "member")):
            node.parent = parent
    invalid = set()
    for node in nodes:
        seen = {node}
        cursor = node.parent
        while cursor is not None:
            if cursor in seen:
                invalid.update(seen)
                break
            seen.add(cursor)
            cursor = cursor.parent
    for node in invalid:
        node.parent = None
    roots = []
    for node in nodes:
        if node.parent is None:
            roots.append(node)
        else:
            node.parent.children.append(node)
    if sort:
        known = [(node, value) for node in roots if (value := _sort_value(node, sort)) is not None]
        missing = [node for node in roots if _sort_value(node, sort) is None]
        known.sort(key=lambda item: item[1], reverse=(direction == "desc"))
        roots = [node for node, _ in known] + missing
    result = []
    pending = list(reversed(roots))
    while pending:
        node = pending.pop()
        node.depth = node.parent.depth + 1 if node.parent else 0
        result.append(node)
        node.children.sort(key=lambda child: _natural(child.row.name))
        pending.extend(reversed(node.children))
    return result


def port_window(eligible, page, size):
    """Reference implementation for standalone snapshots without a repository."""
    positions = [i for i, hit in enumerate(eligible) if hit]
    last = max(1, (len(positions) + size - 1) // size)
    start = (min(page, last) - 1) * size
    return len(positions), positions[start:start + size]


def query_interfaces(rows, *, page=1, size=10, filter_key="all", query="", sort="", direction="asc",
                     window=port_window):
    page, size, filter_key, query, sort, direction = validate_query(page, size, filter_key, query, sort, direction)
    all_rows = tuple(rows)
    physical = tuple(row for row in all_rows if row.is_physical)
    optical = sum(row.tx_power_dbm is not None or row.rx_power_dbm is not None for row in all_rows)
    counts = {"all":len(all_rows), "physical":len(physical), "logical":len(all_rows)-len(physical), "optical":optical,
              "up":0, "down":0, "other":0}
    for row in physical or all_rows:
        counts[_group(row)] += 1
    if (filter_key == "physical" and not physical) or (filter_key == "optical" and not optical):
        filter_key = "all"

    def matches(node):
        row = node.row
        if filter_key == "physical" and not row.is_physical:
            return False
        if filter_key == "logical" and row.is_physical:
            return False
        if filter_key == "optical" and row.tx_power_dbm is None and row.rx_power_dbm is None:
            return False
        if filter_key in ("up", "down", "other") and ((physical and not row.is_physical) or _group(row) != filter_key):
            return False
        if not query:
            return True
        cursor = node
        while cursor:
            r = cursor.row
            if any(query in str(value or "").casefold() for value in (r.name,r.descr,r.alias,r.mac)):
                return True
            cursor = cursor.parent
        return False

    ordered = _ordered(all_rows, sort, direction)
    total, positions = window([matches(node) for node in ordered], page, size)
    pages = max(1, (total+size-1)//size)
    page = min(page,pages)
    selected = [ordered[i] for i in positions]
    on_page, seen, rendered = set(selected), set(), []
    for node in selected:
        ancestors = []
        parent = node.parent
        while parent is not None and parent not in seen:
            ancestors.append(parent)
            parent = parent.parent
        for ancestor in reversed(ancestors):
            if ancestor not in seen:
                rendered.append({"row":ancestor.row,"depth":ancestor.depth,"context":ancestor not in on_page})
                seen.add(ancestor)
        if node not in seen:
            rendered.append({"row":node.row,"depth":node.depth,"context":False})
            seen.add(node)
    return {"rows":rendered,"total":total,"pages":pages,"page":page,"size":size,"filter":filter_key,
            "counts":counts,"missing_independent":any(not (_independent(row.link_status,row.link_status_source) and
                _has_protocol(row)) for row in all_rows)}
