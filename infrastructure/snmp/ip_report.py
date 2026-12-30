"""Fleet comparisons of current SNMP address evidence. Never polls a device."""

from datetime import timedelta
from ipaddress import ip_address, ip_network

from django.db import connection, transaction
from django.db.models import (
    Case,
    CharField,
    Count,
    Exists,
    F,
    Func,
    GenericIPAddressField,
    IntegerField,
    OuterRef,
    Q,
    Sum,
    Value,
    When,
)
from django.db.models.functions import Cast, Coalesce, Concat
from django.db.models.fields.json import KeyTextTransform

from domain.snmp.config_inventory import port_key, safe
from infrastructure.devices.models import Device, Replacement
from infrastructure.snmp.models import SnmpAddress

GROUP_SIZE = 10
MEMBER_SIZE = 10


def replace_addresses(device_id, device_ip, inventory, at):
    # Called under the same device lock and transaction as the SNMP poll.
    SnmpAddress.objects.filter(device_id=device_id).delete()
    if inventory:
        SnmpAddress.objects.bulk_create(
            [
                SnmpAddress(
                    device_id=device_id,
                    device_ip=device_ip,
                    agent=inventory.agent,
                    context=inventory.context,
                    port_key=port_key(row["interface"]),
                    polled_at=at,
                    **{"source": inventory.source, **row},
                )
                for row in inventory.rows
            ],
            batch_size=250,
        )


def _current(since, now):
    return SnmpAddress.objects.filter(
        device_ip=F("device__ip"),
        device__snmp__enabled=True,
        device__snmp__last_status="OK",
        polled_at=F("device__snmp__last_poll_at"),
        polled_at__range=(since, now),
        polled_at__gte=F("device__created_at"),
    ).exclude(
        device_id__in=Replacement.objects.filter(detected_at__gt=F("device__snmp__last_poll_at")).values(
            "device_id"
        )
    )


def _coverage(rows):
    devices = rows.values("device_id").annotate(n=Count("pk"), old=Count("pk", filter=Q(source="ipAddrTable")))
    coverage = devices.aggregate(
        devices=Count("*"), addresses=Sum("n", default=0), legacy=Count("old", filter=Q(old__gt=0))
    )
    coverage["total"] = Device.objects.count()
    return coverage


def missing_devices(since, now, page, size):
    """Explain exactly which inventory devices are absent from current IP evidence.

    The same _current() predicate drives search and the missing complement;
    no new SNMP traffic, no assumptions about why a table returned no IPs.
    """
    current = _current(since, now).filter(device_id=OuterRef("pk"))
    replaced = Replacement.objects.filter(device_id=OuterRef("pk"), detected_at__gt=OuterRef("snmp__last_poll_at"))
    missing = Device.objects.filter(~Exists(current)).annotate(
        reason=Case(
            When(snmp__isnull=True, then=Value("No SNMP poll recorded")),
            When(snmp__enabled=False, then=Value("SNMP polling disabled")),
            When(snmp__last_poll_at__isnull=True, then=Value("Not polled yet")),
            When(
                Q(snmp__last_poll_at__lt=F("created_at")) | Exists(replaced),
                then=Value("Device changed since last poll"),
            ),
            When(~Q(snmp__last_status="OK"), then=Value("Latest SNMP poll unsuccessful")),
            When(
                Q(snmp__last_poll_at__lt=since) | Q(snmp__last_poll_at__gt=now),
                then=Value("IP reading outside freshness window"),
            ),
            default=Value("SNMP poll OK; no current eligible IP-MIB addresses"),
            output_field=CharField(),
        )
    )
    total = missing.count()
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    rows = list(
        missing.order_by("name", "ip", "pk").values("id", "name", "ip", "reason", "snmp__last_poll_at")[
            (page - 1) * size : page * size
        ]
    )
    for row in rows:
        row["last_poll_at"] = row.pop("snmp__last_poll_at")
        row["name"] = row["name"] or row["ip"]
    return {
        "missing": total,
        "total": Device.objects.count(),
        "page": page,
        "pages": pages,
        "size": size,
        "rows": rows,
    }


def _address_filter(query):
    if query.address:
        match = Q(address=str(query.address))
    else:
        match = Q()
        if query.network:
            # PostgreSQL inet ordering respects octets and IPv6 compression.
            match = Q(host_ip__range=(str(query.network.network_address), str(query.network.broadcast_address)))
        if query.suffix:
            match |= Q(address__endswith="." + ".".join(map(str, query.suffix)))
    return match


def _latest_assignments(rows, query):
    # Other inventory names for the same pinned interface can carry an
    # older address. Compare poll times before narrowing to the searched IP.
    newer = rows.filter(
        agent=OuterRef("agent"), context=OuterRef("context"), if_index=OuterRef("if_index")
    ).filter(
        Q(polled_at__gt=OuterRef("polled_at"))
        | Q(polled_at=OuterRef("polled_at"), device_id__lt=OuterRef("device_id"))
    )
    return rows.alias(host_ip=Cast("address", GenericIPAddressField())).filter(
        _address_filter(query), ~Exists(newer)
    )


def _port_evidence(items, since, now):
    """IF-MIB can verify a port independently of any IP-MIB binding."""
    from infrastructure.devices.models import PortReading

    wanted = {
        (m["device_id"], port_key(m["interface"]))
        for m in items
        if m["state"] == "backup" and m["interface"] and m.get("ownership") != "nat"
    }
    if not wanted:
        return
    valid = PortReading.objects.filter(
        device_id__in={dev for dev, _ in wanted},
        device__snmp__enabled=True,
        device__snmp__last_status="OK",
        device__ports_polled_at__gte=F("device__created_at"),
        device__ports_polled_at__lte=now,
    ).exclude(
        device_id__in=Replacement.objects.filter(detected_at__gt=F("device__ports_polled_at")).values("device_id")
    )
    ports = {}
    for dev, name, admin, oper, at in valid.values_list(
        "device_id", "name", "admin", "oper", "device__ports_polled_at"
    ).iterator():
        key = (dev, port_key(name))
        if key not in wanted:
            continue
        state = (
            "stale"
            if at < since
            else "admin-down"
            if admin == "down"
            else "down"
            if oper in ("down", "lowerLayerDown")
            else "up"
            if admin == oper == "up"
            else "unknown"
        )
        ports[key] = (state, at) if key not in ports else None
    for item in items:
        if item["state"] == "backup" and (port := ports.get((item["device_id"], port_key(item["interface"])))):
            item["port_state"], item["port_polled_at"] = port


def search_ips(since, now, query, page, size, suggest, kind="all", minutes=35, direction="asc"):
    # Counts, sorted keys and their details must describe the same publication.
    # In an existing transaction its caller owns the isolation level.
    standalone = connection.get_autocommit()
    with transaction.atomic():
        if standalone:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        return _search(since, now, query, page, size, suggest, kind, minutes, direction)


def _search(since, now, query, page, size, suggest, kind, minutes, direction):
    from infrastructure.snmp.models import RouteEntry
    from infrastructure.snmp.route_report import BGP, REFERENCES, matching_routes, serialize_route

    rows = _current(since, now)
    assignments = _latest_assignments(rows if suggest else _current(now - timedelta(days=7), now), query)
    if suggest:
        ips = list(assignments.order_by("address").values_list("address", flat=True).distinct()[:15])
        if len(ips) < 15 and query.network is not None:
            routes, _, _ = matching_routes(query, now, minutes)
            routes = routes.filter(
                start__gte=int(query.network.network_address), end__lte=int(query.network.broadcast_address)
            )
            prefixes = routes.order_by("prefix").values_list("prefix", flat=True).distinct()[: 15 - len(ips)]
            ips.extend(p for p in prefixes if p not in ips)
        return {"ips": ips}
    routes, live, backup = matching_routes(query, now, minutes)
    filters = {
        "interface": Q(protocol="Interface IP"),
        "bgp": Q(protocol__in=BGP),
        "reference": Q(protocol__in=REFERENCES),
    }
    filters["route"] = ~Q(protocol__in=("Interface IP", *BGP, *REFERENCES))
    # A default route covers every host. Keep it accessible without filling
    # thousands of pages ahead of real host hits. Explicit /0 includes all.
    defaults = Q(pk__isnull=True)
    broad = Q(pk__isnull=True)
    net = query.network or (ip_network(query.address) if query.address else None)
    if net and net.prefixlen:
        defaults = (
            Q(prefix_length=0, family=net.version)
            & (filters["route"] | Q(protocol="BGP"))
            & (Q(next_hop="") | ~Q(hop_ip__range=(str(net.network_address), str(net.broadcast_address))))
        )
        # A whole-address-space policy is not an address-specific reference.
        # Keep it inspectable, but outside the normal search and References.
        # A bounding /0 for a restricted wildcard/range is not a catch-all.
        broad = Q(
            prefix_length=0, family=net.version, start=0,
            end=(1 << net.max_prefixlen) - 1, fixed_bits__isnull=True,
        ) & filters["reference"]
    filters["reference"] &= ~broad
    filters["broad"] = broad
    filters["route"] &= ~defaults
    filters["bgp"] &= ~defaults
    filters["default"] = defaults
    route_counts = routes.aggregate(**{k: Count("pk", filter=v) for k, v in filters.items()})
    observed = assignments
    if route_counts["interface"]:
        # One result for a configured address verified on this exact port. An
        # unnamed SNMP context inherits the routing instance of the binding.
        configured = (
            routes.filter(
                filters["interface"], snapshot__device_id=OuterRef("device_id"), port_key=OuterRef("port_key")
            )
            .alias(
                address_text=Func(
                    Cast("prefix", GenericIPAddressField()), function="HOST", output_field=CharField()
                )
            )
            .filter(address_text=OuterRef("address"))
            .annotate(poll_context=Cast(OuterRef("context"), CharField()))
            .filter(Q(poll_context="") | Q(context=OuterRef("context")))
        )
        assignments = assignments.filter(~Exists(configured))
    interface_key = Func(F("device_id"), F("if_index"), function="ROW", output_field=CharField())
    assignment_stats = assignments.aggregate(
        count=Count("id"),
        devices=Count("device_id", distinct=True),
        interfaces=Count(interface_key, distinct=True),
    )
    counts = {**route_counts, "interface": route_counts["interface"] + assignment_stats["count"]}
    if kind != "all":
        routes = routes.filter(filters[kind])
    elif route_counts["default"] or route_counts["broad"]:
        routes = routes.exclude(defaults | broad)
    ic = assignment_stats["count"] if kind in ("all", "interface") else 0
    rc = sum(route_counts.values()) - route_counts["default"] - route_counts["broad"] if kind == "all" else route_counts[kind]
    total = ic + rc
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    offset = (page - 1) * size
    # Merge only page keys in PostgreSQL. A route prefix is ordered by the
    # numeric network address (host() removes its mask); the secondary keys
    # retain deterministic evidence priority for identical IP addresses.
    keys = ("sort_ip", "sort_kind", "sort_rank", "sort_prefix", "sort_device", "row_id")
    host = Cast(
        Func(Cast("prefix", GenericIPAddressField()), function="HOST", output_field=CharField()),
        GenericIPAddressField(),
    )
    assignment_keys = (
        assignments.order_by()
        .annotate(
            sort_ip=Cast("address", GenericIPAddressField()),
            sort_kind=Value(0),
            sort_rank=Case(When(address_status="duplicate", then=0), When(state="up", then=1), default=2),
            sort_prefix=Coalesce("prefix_length", Value(-1), output_field=IntegerField()),
            sort_device=F("device_id"),
            row_id=F("pk"),
        )
        .values(*keys)
    )
    route_keys = (
        routes.order_by()
        .annotate(
            sort_ip=Coalesce(Cast(KeyTextTransform("first", "details"), GenericIPAddressField()), host),
            sort_kind=Value(1),
            sort_rank=Case(When(snapshot__source="snmp", then=0), default=1),
            sort_prefix=F("prefix_length"),
            sort_device=F("snapshot__device_id"),
            row_id=F("pk"),
        )
        .values(*keys)
    )
    results = []
    if total:
        key_query = (
            assignment_keys.union(route_keys, all=True) if ic and rc else assignment_keys if ic else route_keys
        )
        page_keys = list(
            key_query.order_by(
                "-sort_ip" if direction == "desc" else "sort_ip",
                "sort_kind",
                "sort_rank",
                "-sort_prefix",
                "sort_device",
                "row_id",
            )[offset : offset + size]
        )
        aid = [k["row_id"] for k in page_keys if k["sort_kind"] == 0]
        rid = [k["row_id"] for k in page_keys if k["sort_kind"] == 1]
        hydrated = {}
        for item in SnmpAddress.objects.filter(pk__in=aid).values(
            "id",
            "device_id",
            "device__name",
            "device_ip",
            "interface",
            "address",
            "prefix_length",
            "description",
            "state",
            "address_status",
            "polled_at",
            "context",
            "device__device_type",
            "source",
        ):
            item["device"] = item.pop("device__name") or item["device_ip"]
            if item["polled_at"] < since:
                item.update(state="stale", address_status="unknown")
            item["kind"] = "interface"
            item["vendor"] = item.pop("device__device_type")
            item["description"] = safe(item["description"])
            hydrated[(0, item.pop("id"))] = item
        configured = list(RouteEntry.objects.filter(pk__in=rid).select_related("snapshot__device"))
        device_ids = {r.snapshot.device_id for r in configured if r.protocol == "Interface IP"}
        readings = {
            (r.device_id, r.address, r.port_key, r.context): r
            for r in observed.filter(
                device_id__in=device_ids,
                address__in={r.prefix.split("/")[0] for r in configured if r.protocol == "Interface IP"},
            )
        }
        for route in configured:
            item = serialize_route(route, query)
            if item["kind"] == "interface":
                key = (item["device_id"], item["address"], route.port_key)
                live_ip = readings.get((*key, route.context)) or readings.get((*key, ""))
                if live_ip and live_ip.polled_at < since:
                    item["stale_at"] = live_ip.polled_at
                elif live_ip:
                    item.update(
                        state=live_ip.state,
                        polled_at=live_ip.polled_at,
                        address_status=live_ip.address_status,
                        source=live_ip.source,
                        snmp_description=safe(live_ip.description),
                    )
            hydrated[(1, route.pk)] = item
        results = [
            hydrated[(k["sort_kind"], k["row_id"])] for k in page_keys if (k["sort_kind"], k["row_id"]) in hydrated
        ]
    _port_evidence([m for m in results if m["kind"] == "interface"], since, now)
    if ic and rc:
        devices = (
            assignments.order_by()
            .values_list("device_id", flat=True)
            .union(routes.order_by().values_list("snapshot__device_id", flat=True))
            .count()
        )
    elif rc:
        devices = routes.order_by().values("snapshot__device_id").distinct().count()
    else:
        devices = assignment_stats["devices"] if ic else 0
    coverage = _coverage(rows)
    from infrastructure.snmp.models import RouteSnapshot

    coverage["indexed"] = backup.count()
    coverage["unsupported"] = RouteSnapshot.objects.filter(
        source="backup", status__in=["failed", "no-prefixes"]
    ).count()
    backup = backup.filter(
        Exists(RouteEntry.objects.filter(snapshot_id=OuterRef("pk"), protocol__in=("Static", "Aggregate", "BGP")))
    )
    route_cov = RouteSnapshot.objects.filter(
        Q(pk__in=live.values("pk")) | Q(pk__in=backup.values("pk"))
    ).aggregate(
        route_devices=Count("device_id", distinct=True, filter=Q(source="snmp")),
        backup_route_devices=Count("device_id", distinct=True, filter=Q(source="backup")),
        route_covered=Count("device_id", distinct=True),
    )
    coverage.update(
        **route_cov,
        route_missing=max(0, coverage["total"] - route_cov["route_covered"]),
        route_limited=RouteSnapshot.objects.filter(
            source="snmp", status="limited", device_ip=F("device__ip")
        ).count(),
    )
    return {
        "count": total,
        "devices": devices,
        "interfaces": (assignment_stats["interfaces"] + route_counts["interface"])
        if kind in ("all", "interface")
        else 0,
        "query": query.text,
        "page": page,
        "pages": pages,
        "size": size,
        "kind": kind,
        "direction": direction,
        "counts": {**counts, "all": sum(counts.values()) - counts["default"] - counts["broad"]},
        "rows": results,
        "coverage": coverage,
    }


# Compare narrow ownership rows before fetching any member payloads. The
# only interpolated SQL comes from the ORM or fixed predicates below.
_DUPLICATES = """
WITH ranked AS MATERIALIZED (
    SELECT r.*,
           dense_rank() OVER (PARTITION BY agent, context, if_index ORDER BY polled_at DESC, device_id) AS rank,
           bool_or(device_match) OVER (PARTITION BY agent, context) AS alias_match
    FROM ({current}) r
), bindings AS MATERIALIZED (
    SELECT DISTINCT ON (dev, address, context, port_key) *
    FROM ({configured}) c
    ORDER BY dev, address, context, port_key, (ownership='shared') DESC, id
), evidence AS (
    SELECT a.id AS live_id, b.id AS backup_id, coalesce(a.device_id,b.dev) AS device_id,
           coalesce(a.agent,b.pinned,b.management) AS agent, coalesce(b.context,a.context) AS context,
           coalesce(a.address,b.address) AS address, coalesce(a.scope,'') AS scope,
           CASE WHEN a.id IS NULL THEN 'backup' WHEN a.stale THEN 'stale' ELSE a.state END AS state,
           CASE WHEN a.stale THEN 'unknown' ELSE a.address_status END AS status,
           coalesce(a.matched OR a.alias_match,false) OR coalesce(b.matched,false) AS matched,
           b.ownership, (a.uncertain OR lower(coalesce(b.context,a.context)) IN ('?', 'unknown') OR
               (b.id IS NULL AND a.context='' AND coalesce(bool_or(b.context<>'' OR b.ownership='shared')
                   OVER (PARTITION BY coalesce(a.device_id,b.dev),coalesce(a.address,b.address)),false))) AS uncertain
    FROM (SELECT * FROM ranked WHERE rank=1) a
    FULL JOIN bindings b ON b.dev=a.device_id AND b.address=a.address AND b.port_key=a.port_key
        AND (a.context='' OR a.context=b.context) AND b.ownership!='nat'
    WHERE (coalesce(a.scope,'')='' OR (a.address_status='duplicate' AND NOT a.stale))
      AND (coalesce(b.ownership,'')!='shared' OR (a.address_status='duplicate' AND NOT a.stale))
), candidates AS MATERIALIZED (
    SELECT address, context, scope, count(*) AS assignments, count(DISTINCT agent) AS agents,
           count(*) FILTER (WHERE state='up') AS up,
           count(DISTINCT agent) FILTER (WHERE state='up' AND NOT uncertain
               AND status IN ('preferred','deprecated','unknown')) AS up_agents,
           count(*) FILTER (WHERE status='duplicate') AS confirmed,
           bool_or(live_id=%s) AS anchored
    FROM evidence
    GROUP BY address,context,scope
    HAVING (bool_or(status='duplicate') OR min(agent)<>max(agent)) AND bool_or(matched)
), stats AS (
    SELECT count(*) AS total, count(*) FILTER (WHERE confirmed=0 AND up_agents>=2) AS priority,
           count(*) FILTER (WHERE confirmed>0) AS confirmed_total,
           count(*) FILTER (WHERE {tier}) AS filtered
    FROM candidates
)
"""
# Publish additions, changes and removals in the same database snapshot.
# Unchanged groups incur no UPDATE, even when successive inventory polls
# replace every underlying SNMP row with a new primary key.
_PUBLISH_FINDINGS = """, removed AS (
    DELETE FROM snmp_ipconflict f
    WHERE NOT EXISTS (SELECT 1 FROM candidates c
        WHERE (c.address,c.context,c.scope)=(f.address,f.context,f.scope))
), saved AS (
    INSERT INTO snmp_ipconflict AS f (address,context,scope,risk,agents,assignments)
    SELECT address,context,scope,
           CASE WHEN confirmed>0 THEN 'reported' WHEN up_agents>=2 THEN 'high' ELSE 'review' END,
           agents,assignments FROM candidates
    ON CONFLICT (address,context,scope) DO UPDATE
    SET risk=excluded.risk, agents=excluded.agents, assignments=excluded.assignments
    WHERE (f.risk,f.agents,f.assignments) IS DISTINCT FROM (excluded.risk,excluded.agents,excluded.assignments)
)
SELECT * FROM stats
"""

_DUPLICATE_PAGE = """, selected AS MATERIALIZED (
    SELECT * FROM candidates WHERE {tier} AND (%s OR anchored)
    ORDER BY confirmed DESC, up_agents DESC, up DESC, assignments DESC, address::inet, context, scope
    LIMIT %s OFFSET (SELECT least(%s, greatest(0,(filtered-1)/%s))*%s FROM stats)
), peers AS (
    SELECT r.*, s.confirmed, s.assignments, s.agents, s.up, s.up_agents,
           row_number() OVER (PARTITION BY r.address,r.context,r.scope,r.agent
                              ORDER BY (r.status='duplicate') DESC NULLS LAST, (r.state='up') DESC,
                                       r.device_id,r.live_id,r.backup_id) AS port_no
    FROM evidence r JOIN selected s USING (address,context,scope)
)
SELECT stats.*,p.* FROM stats LEFT JOIN peers p ON true
ORDER BY confirmed DESC,up_agents DESC,up DESC,assignments DESC,address::inet,context,scope,
         port_no,(status='duplicate') DESC NULLS LAST,(state='up') DESC,device_id,live_id,backup_id
"""


def _duplicate_match(query):
    if not query:
        return Value(True), Value(False)
    try:
        if "/" in query:
            network = ip_network(query, strict=False)
            return Q(host_ip__range=(str(network.network_address), str(network.broadcast_address))), Value(False)
        address = str(ip_address(query))
    except ValueError:
        return (
            Q(address__icontains=query)
            | Q(interface__icontains=query)
            | Q(aggregate__icontains=query)
            | Q(description__icontains=query),
            Q(device__name__icontains=query) | Q(device_ip__icontains=query),
        )
    return Q(address=address), Q(device_ip__iexact=address)


def _member(row, live, backup):
    reading = live.get(row["live_id"])
    config = backup.get(row["backup_id"])
    device = reading.device if reading else config.snapshot.device
    description = (config.description if config else "") or (reading.description if reading else "")
    return dict(
        id=reading.pk if reading else -config.pk,
        device_id=device.pk,
        device=device.name or device.ip,
        vendor=device.device_type,
        device_ip=device.ip,
        interface=reading.interface if reading else config.interface or "Static NAT",
        description=safe(description),
        state=row["state"],
        address_status=row["status"],
        source=reading.source if reading else "backup",
        polled_at=reading.polled_at if reading else None,
        backup_at=config.snapshot.captured_at if config else None,
        ownership=row["ownership"],
        if_index=reading.if_index if reading else None,
        aggregate=reading.aggregate if reading else "",
        members=reading.members if reading else [],
        member_count=reading.member_count if reading else 0,
    )


def _explanation(item):
    if item["confirmed"]:
        return "The device reported a duplicate address in its latest SNMP reading."
    if item["up_agents"] >= 2:
        return "Distinct agents reported this address on Up ports in the same recorded context."
    reasons = []
    states = {m["state"] for m in item["members"]}
    if "backup" in states:
        reasons.append("unverified configured ownership")
    if "stale" in states:
        reasons.append("stale readings")
    if any(m["ownership"] == "nat" for m in item["members"]):
        reasons.append("a static NAT mapping")
    if states & {"admin-down", "down", "unknown"}:
        reasons.append("inactive or unknown ports")
    return (
        "Multiple devices claim this IP. Check "
        + (", ".join(reasons) or "address status and routing context")
        + "."
    )


def duplicate_ips(since, now, query, tier, page, group, subnet=None, size=GROUP_SIZE):
    standalone = connection.get_autocommit()
    with transaction.atomic():
        if standalone:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        return _compare(since, now, query, tier, page, group, subnet, size)


def _compare(since, now, query, tier, page, group, subnet, size, *, publish=False):
    from infrastructure.snmp.models import RouteEntry, IpAnalysis
    from infrastructure.snmp.route_report import _snapshots

    _, backup = _snapshots(now, 0)
    if not publish:
        coverage = _coverage(_current(since, now))
        coverage["indexed"] = backup.count()
        coverage["analysis_at"] = IpAnalysis.objects.filter(pk=1).values_list("analyzed_at", flat=True).first()
    rows = _current(now - timedelta(days=7), now)
    if subnet:
        rows = _latest_assignments(rows, subnet)
    matched, device_match = _duplicate_match(query)
    current = rows.alias(host_ip=Cast("address", GenericIPAddressField())).values(
        "id",
        "device_id",
        "agent",
        "context",
        "address",
        "if_index",
        "state",
        "polled_at",
        "port_key",
        "address_status",
        matched=matched,
        device_match=device_match,
        stale=Q(polled_at__lt=since),
        uncertain=Q(context__iexact="unknown") | Q(description__iregex=r"\manycast\M"),
        scope=Case(
            When(address__regex=r"^fe[89ab]", then=Concat("agent", Value(":"), Cast("if_index", CharField()))),
            default=Value(""),
            output_field=CharField(),
        ),
    )
    configs = RouteEntry.objects.filter(
        snapshot_id__in=backup.values("pk"), ownership__in=("assigned", "shared", "nat")
    ).annotate(
        host_ip=Cast("prefix", GenericIPAddressField()),
        address=Func(Cast("prefix", GenericIPAddressField()), function="HOST", output_field=CharField()),
    )
    if subnet:
        configs = configs.filter(_address_filter(subnet))
    match = Value(True)
    if query:
        try:
            net = ip_network(query, strict=False)
            match = Q(host_ip__range=(str(net.network_address), str(net.broadcast_address))) | Q(
                snapshot__device_ip=query
            )
        except ValueError:
            match = (
                Q(address__icontains=query)
                | Q(interface__icontains=query)
                | Q(description__icontains=query)
                | Q(snapshot__device__name__icontains=query)
                | Q(snapshot__device_ip__icontains=query)
            )
    from django.db.models import Subquery

    pinned = SnmpAddress.objects.filter(
        device_id=OuterRef("snapshot__device_id"),
        device_ip=OuterRef("snapshot__device_ip"),
        polled_at__range=(now - timedelta(days=7), now),
    )
    configs = configs.values(
        "id",
        "address",
        "context",
        "port_key",
        "ownership",
        dev=F("snapshot__device_id"),
        management=F("snapshot__device_ip"),
        matched=match,
        pinned=Subquery(pinned.values("agent")[:1]),
    )
    predicate = {
        "all": "true",
        "confirmed": "confirmed>0",
        "up": "confirmed=0 AND up_agents>=2",
        "risk": "confirmed>0 OR up_agents>=2",
        "other": "confirmed=0 AND up_agents<2",
    }[tier]
    sql, params = current.query.sql_with_params()
    config_sql, config_params = configs.query.sql_with_params()
    with connection.cursor() as cursor:
        statement = _DUPLICATES.format(current=sql, configured=config_sql, tier=predicate)
        if publish:
            cursor.execute(statement + _PUBLISH_FINDINGS, (*params, *config_params, group))
            return dict(zip([f.name for f in cursor.description], cursor.fetchone()))
        cursor.execute(
            statement + _DUPLICATE_PAGE.format(tier=predicate),
            (*params, *config_params, group, not group, size, 0 if group else page - 1, size, size),
        )
        fields = [column.name for column in cursor.description]
        records = [dict(zip(fields, row)) for row in cursor.fetchall()]
    stats = records[0]
    live_ids = {r["live_id"] for r in records if r["live_id"]}
    backup_ids = {r["backup_id"] for r in records if r["backup_id"]}
    live = SnmpAddress.objects.select_related("device").in_bulk(live_ids)
    saved = RouteEntry.objects.select_related("snapshot__device").in_bulk(backup_ids)
    groups = {}
    for row in records:
        if not row["device_id"]:
            continue
        key = row["address"], row["context"], row["scope"]
        item = groups.setdefault(
            key,
            dict(
                address=row["address"],
                context=row["context"],
                count=row["assignments"],
                scope=row["scope"],
                confirmed=row["confirmed"],
                agents=row["agents"],
                up=row["up"],
                up_agents=row["up_agents"],
                members=[],
            ),
        )
        item["members"].append(_member(row, live, saved))
    selected = list(groups.values())
    _port_evidence([m for g in selected for m in g["members"]], since, now)
    for item in selected:
        item["reason"] = _explanation(item)
        item["risk"] = "High Risk" if item["confirmed"] or item["up_agents"] >= 2 else "Review"
    pages = max(1, (stats["filtered"] + size - 1) // size)
    # Old clients can still request a member detail page. The report itself
    # always returns the entire group on one page.
    if group and selected:
        size = MEMBER_SIZE
        pages = (selected[0]["count"] + size - 1) // size
        page = min(page, pages)
        selected[0]["members"] = selected[0]["members"][(page - 1) * size : page * size]
    return {
        "coverage": coverage,
        "total": stats["total"],
        "priority": stats["priority"],
        "confirmed_total": stats["confirmed_total"],
        "size": size,
        "page": min(page, pages),
        "pages": pages,
        "groups": selected,
        "detail": bool(group),
        "changed": bool(group and not selected),
    }


@transaction.atomic
def analysis_tick():
    """Evaluate the entire fleet independently, even when no operator is signed in."""
    from infrastructure.snmp.services import _build_use_cases
    from infrastructure.snmp.models import IpAnalysis

    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [0x5641554C544950])
        if not cursor.fetchone()[0]:
            return
    now, minutes = _build_use_cases()._ip_window()
    if IpAnalysis.objects.filter(pk=1, analyzed_at__gte=now - timedelta(seconds=50)).exists():
        return
    report = _compare(now - timedelta(minutes=minutes), now, "", "all", 1, None, None, GROUP_SIZE, publish=True)
    IpAnalysis.objects.update_or_create(
        pk=1,
        defaults=dict(
            analyzed_at=now,
            total=report["total"],
            priority=report["priority"],
            confirmed=report["confirmed_total"],
        ),
    )
