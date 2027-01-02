"""Fleet comparisons of current SNMP address evidence. Never polls a device."""

from datetime import timedelta
import json
from ipaddress import ip_address, ip_network

from django.db import DatabaseError, connection, transaction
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
    Value,
    When,
)
from django.db.models.functions import Cast, Coalesce, Concat
from django.db.models.fields.json import KeyTextTransform

from domain.shared.errors import Conflict, NotFound
from domain.snmp.config_inventory import port_key, safe
from infrastructure.devices.models import Device, Replacement
from infrastructure.snmp.models import DeviceSnmp, IpAnalysis, IpConflictIgnore, IpConflictHistory, SnmpAddress

ANALYSIS_LOCK = 0x5641554C544950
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
        device__snmp__poll_scope_valid=True,
        polled_at=F("device__snmp__last_poll_at"),
        polled_at__range=(since, now),
        polled_at__gte=F("device__created_at"),
    ).exclude(
        device_id__in=Replacement.objects.filter(detected_at__gt=F("device__snmp__last_poll_at")).values(
            "device_id"
        )
    )


def _fresh_authority(since, now):
    """Fresh authority is independent of the requested IP/subnet and of
    whether a completed family currently contains *any* usable address."""
    replaced = Replacement.objects.filter(device_id=OuterRef("device_id"),
                                           detected_at__gt=OuterRef("last_poll_at"))
    return DeviceSnmp.objects.filter(
        enabled=True, last_status="OK", poll_scope_valid=True, last_poll_at__range=(since, now),
        last_poll_at__gte=F("device__created_at"),
    ).filter(~Exists(replaced)).order_by().values(
        "device_id", "ip_v4_complete", "ip_v6_complete", "ip_snapshot_context"
    )


def _coverage(rows):
    coverage = rows.aggregate(
        devices=Count("device_id", distinct=True), addresses=Count("pk"),
        legacy=Count("device_id", distinct=True, filter=Q(source="ipAddrTable")),
    )
    coverage["total"] = Device.objects.count()
    return coverage


def device_coverage(since, now):
    """Count inventory devices with current IP readings, including zero coverage."""
    current = _current(since, now).order_by().values("device_id")
    coverage = {"devices": current.distinct().count(), "total": Device.objects.count()}
    coverage["authority_incomplete"] = _fresh_authority(since, now).filter(ip_authority_incomplete=True).exists()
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
            When(snmp__poll_scope_valid=False, then=Value("SNMP settings changed since last poll")),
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
            match |= Q(address__endswith=query.suffix_text)
    return match


def _latest_assignments(rows, query, *, include_subnets=False):
    # Other inventory names for the same pinned interface can carry an
    # older address. Compare poll times before narrowing to the searched IP.
    newer = rows.filter(
        agent=OuterRef("agent"), context=OuterRef("context"), if_index=OuterRef("if_index")
    ).filter(
        Q(polled_at__gt=OuterRef("polled_at"))
        | Q(polled_at=OuterRef("polled_at"), device_id__lt=OuterRef("device_id"))
    )
    rows = rows.alias(host_ip=Cast("address", GenericIPAddressField()))
    match = _address_filter(query)
    # Only explicit address/CIDR searches expand to connected interface
    # subnets; partial text searches and DAD retain their original host matching.
    if include_subnets and (query.address or "/" in query.text) and query.target:
        from infrastructure.snmp.route_report import InetOverlap

        # Missing, /0, or invalid masks never imply address ownership.
        valid = Q(prefix_length__range=(1, 32)) | (
            Q(prefix_length__range=(33, 128)) & Q(address__contains=":")
        )
        rows = rows.alias(
            interface_net=Case(
                When(valid, then=Func(F("host_ip"), F("prefix_length"),
                                      function="set_masklen", output_field=GenericIPAddressField())),
                default=Value(None), output_field=GenericIPAddressField(),
            )
        )
        match |= Q(InetOverlap(F("interface_net"), Cast(Value(str(query.target)), GenericIPAddressField())))
    return rows.filter(match, ~Exists(newer))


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
        device__snmp__poll_scope_valid=True,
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


def search_ips(since, now, query, page, size, suggest, kind="all", minutes=35, direction="asc",
               include_config=False, destinations_only=False, owner_id=None):
    # Counts, sorted keys and their details must describe the same publication.
    # In an existing transaction its caller owns the isolation level.
    from infrastructure.snmp.search_limits import search_budget, translate_search_timeout

    standalone = connection.get_autocommit()
    try:
        with transaction.atomic():
            if standalone:
                with connection.cursor() as cursor:
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            with search_budget(connection, owner_id=owner_id, suggest=suggest, standalone=standalone):
                return _search(since, now, query, page, size, suggest, kind, direction,
                               include_config, destinations_only)
    except DatabaseError as exc:
        translate_search_timeout(exc)


def _evidence_filters(query):
    """Detailed API searches retain the separate policy and default-route filters."""
    from infrastructure.snmp.route_report import BGP, REFERENCES

    filters = {
        "configured": Q(protocol="Interface IP"),
        "bgp": Q(protocol__in=BGP),
        "reference": Q(protocol__in=REFERENCES),
    }
    filters["route"] = ~Q(protocol__in=("Interface IP", *BGP, *REFERENCES))
    # A default route covers every host. Keep it accessible without filling
    # thousands of pages ahead of real host hits. Explicit /0 includes all.
    defaults = Q(pk__isnull=True)
    broad = Q(pk__isnull=True)
    net = query.target
    if net and net.prefixlen:
        hop_match = Q(hop_ip__range=(str(net.network_address), str(net.broadcast_address)))
        if query.suffix:
            hop_match |= Q(next_hop__endswith=query.suffix_text)
        defaults = (
            Q(prefix_length=0, family=net.version)
            & (filters["route"] | Q(protocol="BGP"))
            & (Q(next_hop="") | ~hop_match)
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
    return filters


def _destination_order(query):
    """Rank direct hits first; sort every group by numeric IP regardless of source."""
    if query.address:
        # Exact host hits across interfaces, routes and BGP precede covering subnets.
        target = query.target
        host_priority = Case(When(address=str(query.address), then=0), default=1)
        route_priority = Case(
            When(start=int(target.network_address), end=int(target.broadcast_address),
                 family=target.version, then=0), default=1
        )
        return host_priority, route_priority
    if query.network and "/" in query.text:
        net = query.network
        hosts = Case(When(host_ip__range=(str(net.network_address), str(net.broadcast_address)), then=0), default=1)
        destinations = Case(
            When(start__gte=int(net.network_address), end__lte=int(net.broadcast_address),
                 family=net.version, then=0), default=1
        )
        return hosts, destinations
    if not (query.network and query.suffix):
        return Value(0), Value(0)
    # For two-ended partial text, prefix hits still precede suffix-only hits.
    net = query.network
    hosts = Case(When(host_ip__range=(str(net.network_address), str(net.broadcast_address)), then=0), default=1)
    destinations = Case(
        When(start__lte=int(net.broadcast_address), end__gte=int(net.network_address), then=0), default=1
    )
    return hosts, destinations


def _ordered_keys(assignments, routes, host_order, route_order, destinations_only):
    # Merge only page keys in PostgreSQL. A route prefix is ordered by the
    # numeric network address (host() removes its mask); the secondary keys
    # retain deterministic evidence priority for identical IP addresses.
    keys = ("sort_ip", "sort_kind", "sort_rank", "sort_prefix", "sort_device", "row_id", "priority")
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
            priority=host_order,
        )
        .values(*keys)
    )
    route_keys = (
        routes.order_by()
        .annotate(
            sort_ip=host if destinations_only else Coalesce(Cast(KeyTextTransform("first", "details"), GenericIPAddressField()), host),
            sort_kind=Value(1),
            sort_rank=Value(1),
            sort_prefix=F("prefix_length"),
            sort_device=F("snapshot_id" if destinations_only else "snapshot__device_id"),
            row_id=F("pk"),
            priority=route_order,
        )
        .values(*keys)
    )
    return assignment_keys, route_keys


def _destination_page(assignments, query, now, kind, page, size, direction):
    """Build one narrow set of eligible hits for totals, filters and ordered page keys.

    The backup join mirrors _current_backup_snapshots. The same current points
    also drive coverage, including invalid, absent and failed indexes. Match
    facts before joining so a selective GiST lookup need not probe every device.
    """
    from infrastructure.snmp.models import RouteEntry
    from infrastructure.snmp.route_report import (
        BGP, UNUSABLE_RECOVERY_STATES, _valid_points, index_failures, matching_entries,
    )

    routes = matching_entries(RouteEntry.objects.all(), query, destinations_only=True)
    hosts, facts = _ordered_keys(assignments, routes, *_destination_order(query), True)
    points = _valid_points(include_unusable=True).filter(captured_at__lte=now).order_by().values(
        "device_id", "ip", "folder", "file", "captured_at", "state")
    point_sql, point_params = points.query.sql_with_params()
    host_sql, host_params = hosts.annotate(port=F("if_index")).query.sql_with_params()
    fact_sql, fact_params = facts.annotate(proto=F("protocol")).query.sql_with_params()
    # Only fixed fragments and ORM-generated SQL are interpolated.
    order = ("priority, " if direction == "relevance" else "") + (
        "sort_ip DESC" if direction == "desc" else "sort_ip")
    order += ",sort_kind,sort_rank,sort_prefix DESC,sort_device,row_id"
    with connection.cursor() as cursor:
        cursor.execute(f"""
            WITH current_files AS MATERIALIZED (
                SELECT p.device_id, p.state = ANY(%s) AS invalid, s.id, s.status
                FROM ({point_sql}) p LEFT JOIN snmp_routesnapshot s
                  ON s.source='backup' AND s.device_id=p.device_id AND s.device_ip=p.ip
                  AND s.folder=p.folder AND s.file=p.file AND s.captured_at=p.captured_at
            ), ready AS MATERIALIZED (
                SELECT id, device_id FROM current_files WHERE NOT invalid AND status='ready'
            ), facts AS MATERIALIZED ({fact_sql}), hits AS MATERIALIZED (
                SELECT h.*, 'interface' AS category FROM ({host_sql}) h
                UNION ALL
                SELECT f.sort_ip, f.sort_kind, f.sort_rank, f.sort_prefix, r.device_id,
                       f.row_id, f.priority, NULL, CASE WHEN f.proto='Static' THEN 'route' ELSE 'bgp' END
                FROM facts f JOIN ready r ON r.id=f.sort_device
            ), filtered AS NOT MATERIALIZED (
                SELECT *, (%s='all' OR category=%s) AS selected FROM hits
            ), totals AS (
                SELECT count(*) FILTER (WHERE selected) AS n,
                       count(DISTINCT sort_device) FILTER (WHERE selected) AS devices,
                       count(DISTINCT (sort_device,port)) FILTER (WHERE selected AND sort_kind=0) AS interfaces,
                       count(*) FILTER (WHERE category='interface') AS hosts,
                       count(*) FILTER (WHERE category='route') AS routes,
                       count(*) FILTER (WHERE category='bgp') AS bgp
                FROM filtered
            ), coverage AS (
                SELECT count(*) FILTER (WHERE invalid) AS invalid, count(*) FILTER (WHERE NOT invalid) AS usable,
                       (SELECT jsonb_object_agg(status,n)::text FROM (
                           SELECT status,count(*) n FROM current_files
                           WHERE NOT invalid AND status IS NOT NULL GROUP BY status
                       ) statuses) AS statuses,
                       (SELECT count(*) FROM ready) AS indexed,
                       (SELECT count(*) FROM ready r WHERE EXISTS (
                           SELECT FROM snmp_routeentry e WHERE e.snapshot_id=r.id AND e.protocol = ANY(%s)
                       )) AS route_devices
                FROM current_files
            )
            SELECT t.*, c.*, k.sort_kind, k.row_id FROM totals t CROSS JOIN coverage c
            LEFT JOIN LATERAL (
                SELECT * FROM filtered WHERE selected
                ORDER BY {order}
                LIMIT %s OFFSET least(%s,greatest(0,(t.n-1)/%s))*%s
            ) k ON true
            ORDER BY {order}
        """, [list(UNUSABLE_RECOVERY_STATES), *point_params, *fact_params, *host_params, kind, kind,
              ["Static", *BGP], size, page-1, size, size])
        fields = [column.name for column in cursor.description]
        records = [dict(zip(fields, row)) for row in cursor.fetchall()]
    stats = records[0]
    failures = index_failures(json.loads(stats["statuses"] or "{}"), stats)
    coverage = dict(backup_index_statuses=failures, unsupported=sum(failures.values()),
                    indexed=stats["indexed"], backup_route_devices=stats["route_devices"])
    counts = dict(interface=stats["hosts"], route=stats["routes"], bgp=stats["bgp"])
    return stats, counts, coverage, [r for r in records if r["row_id"] is not None]


def _search(since, now, query, page, size, suggest, kind, direction, include_config, destinations_only):
    from infrastructure.snmp.models import RouteEntry
    from infrastructure.snmp.route_report import BGP, matching_routes, serialize_route

    rows = _current(since, now)
    assignments = _latest_assignments(rows, query, include_subnets=destinations_only and not suggest)
    if suggest or not destinations_only:
        routes, backup = matching_routes(query, now, destinations_only=destinations_only)
    host_order, route_order = _destination_order(query) if destinations_only and suggest else (Value(0), Value(0))
    # Preserve the SNMP-only interface contract for older API clients.
    if not destinations_only and not include_config and kind != "configured":
        routes = routes.exclude(protocol="Interface IP")
    if suggest:
        if destinations_only:
            ips = list(assignments.annotate(priority=host_order).order_by("priority", "host_ip")
                       .values_list("address", flat=True).distinct()[:15])
            if len(ips) < 15 and (query.network or query.suffix):
                if query.network:
                    routes = routes.filter(prefix_length__gte=query.network.prefixlen)
                prefixes = routes.order_by("start", "prefix").values_list("prefix", flat=True).distinct()[:15]
                ips.extend(prefixes)
            return {"ips": ips[:15]}
        ips = list(assignments.order_by("host_ip").values_list("address", flat=True).distinct()[:15])
        if len(ips) < 15 and (query.network or query.suffix or include_config):
            hosts = routes.filter(protocol__in=("Interface IP", "IP literal")).order_by("start").values_list(
                "prefix", flat=True
            ).distinct()[:15]
            ips.extend(host for prefix in hosts if (host := prefix.split("/")[0]) not in ips)
            if len(ips) < 15 and query.network:
                prefixes = routes.exclude(protocol__in=("Interface IP", "IP literal")).filter(
                    start__gte=int(query.network.network_address), end__lte=int(query.network.broadcast_address),
                    family=query.network.version,
                ).order_by("start").values_list("prefix", flat=True).distinct()[:15]
                ips.extend(p for p in prefixes if p not in ips)
        return {"ips": ips[:15]}
    if destinations_only:
        stats, counts, backup_coverage, page_keys = _destination_page(
            assignments, query, now, kind, page, size, direction)
        total, devices = stats["n"], stats["devices"]
        assignment_stats = {"interfaces": stats["interfaces"]}
        regular_routes = counts["route"] + counts["bgp"]
        pages = max(1, (total + size - 1) // size)
        page = min(page, pages)
    else:
        filters = _evidence_filters(query)
        route_counts = routes.aggregate(**{k: Count("pk", filter=v) for k, v in filters.items()})
        interface_key = Func(F("device_id"), F("if_index"), function="ROW", output_field=CharField())
        assignment_stats = assignments.aggregate(
            count=Count("id"),
            devices=Count("device_id", distinct=True),
            interfaces=Count(interface_key, distinct=True),
        )
        counts = {**route_counts, "interface": assignment_stats["count"]}
        if kind == "interface":
            routes = routes.none()
        elif kind != "all":
            routes = routes.filter(filters[kind])
        elif route_counts.get("default") or route_counts.get("broad"):
            routes = routes.exclude(filters["default"] | filters["broad"])
        ic = assignment_stats["count"] if kind in ("all", "interface") else 0
        regular_routes = sum(route_counts.values()) - route_counts.get("default", 0) - route_counts.get("broad", 0)
        rc = regular_routes if kind == "all" else route_counts.get(kind, 0)
        total = ic + rc
        pages = max(1, (total + size - 1) // size)
        page = min(page, pages)
        offset = (page - 1) * size
        assignment_keys, route_keys = _ordered_keys(assignments, routes, host_order, route_order, destinations_only)
        if total:
            key_query = (
                assignment_keys.union(route_keys, all=True) if ic and rc else assignment_keys if ic else route_keys
            )
            page_keys = list(
                key_query.order_by(
                    *(("priority",) if direction == "relevance" else ()),
                    "-sort_ip" if direction == "desc" else "sort_ip",
                    "sort_kind",
                    "sort_rank",
                    "-sort_prefix",
                    "sort_device",
                    "row_id",
                )[offset : offset + size]
            )
    results = []
    if total:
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
            vendor = item.pop("device__device_type")
            if not destinations_only:
                item["vendor"] = vendor
            else:
                # Do not send context diagnostics in the compact search UI.
                item.pop("context", None)
                if (query.address or "/" in query.text) and query.target:
                    host_address = ip_address(item["address"])
                    if (host_address.version == query.target.version and host_address not in query.target
                            and item["prefix_length"]):
                        # Only a genuine overlapping subnet can reach this branch.
                        item["subnet_match"] = str(ip_network(
                            (host_address, item["prefix_length"]), strict=False))
            item["description"] = safe(item["description"])
            hydrated[(0, item.pop("id"))] = item
        route_page = RouteEntry.objects.filter(pk__in=rid).select_related("snapshot__device")
        if destinations_only:
            route_page = route_page.defer("details").annotate(
                verification=F("snapshot__device__recoverypoint__state")
            )
        for route in route_page:
            hydrated[(1, route.pk)] = serialize_route(route, query, destinations_only=destinations_only)
        results = [
            hydrated[(k["sort_kind"], k["row_id"])] for k in page_keys if (k["sort_kind"], k["row_id"]) in hydrated
        ]
    coverage = _coverage(rows)
    if destinations_only:
        coverage.update(backup_coverage)
    else:
        if total <= size:
            devices = len({item["device_id"] for item in results})
        elif ic and rc:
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
        from infrastructure.snmp.route_report import backup_index_status_counts

        coverage["backup_index_statuses"] = backup_index_status_counts(now)
        coverage["unsupported"] = sum(coverage["backup_index_statuses"].values())
        route_entries = RouteEntry.objects.filter(snapshot_id=OuterRef("pk"), protocol__in=("Static", *BGP))
        coverage.update(backup.aggregate(indexed=Count("pk"), backup_route_devices=Count("pk", filter=Exists(route_entries))))
    return {
        "count": total,
        "devices": devices,
        "interfaces": assignment_stats["interfaces"] if kind in ("all", "interface") else 0,
        "query": query.text,
        "page": page,
        "pages": pages,
        "size": size,
        "kind": kind,
        "direction": direction,
        "counts": {**counts, "all": regular_routes + counts["interface"]},
        "rows": results,
        "coverage": coverage,
    }


# Compare narrow ownership rows before fetching any member payloads. The
# only interpolated SQL comes from the ORM or fixed predicates below.
_LIVE_EVIDENCE = """
WITH fresh_authority AS MATERIALIZED ({fresh_authority}), ranked AS MATERIALIZED (
    SELECT r.*,
           dense_rank() OVER (PARTITION BY agent, context, if_index ORDER BY polled_at DESC, device_id) AS rank,
           bool_or(device_match) OVER (PARTITION BY agent, context) AS alias_match
    FROM ({current}) r
), evidence AS (
    SELECT id AS live_id, NULL::bigint AS backup_id, port_key AS member_port,
           if_index, device_id, agent, context, address, scope, state,
           address_status AS status, (matched OR alias_match) AS matched,
           NULL::text AS ownership, uncertain
    FROM ranked
    WHERE rank=1 AND (scope='' OR address_status='duplicate')
)
"""

# Only explicit assignments from eligible recovery points. Compare these in a
# separate, on-demand report. They must never feed live risk or notifications.
_BACKUP_EVIDENCE = """
WITH bindings AS (
    SELECT DISTINCT ON (dev, address, context, port_key) *
    FROM ({configured}) c
    ORDER BY dev, address, context, port_key, (ownership='shared') DESC, id
), evidence AS (
    SELECT NULL::bigint AS live_id, id AS backup_id, port_key AS member_port, NULL::integer AS if_index, dev AS device_id,
           coalesce(pinned,management) AS agent, context, address, '' AS scope,
           'backup' AS state, NULL::text AS status, matched, ownership, true AS uncertain
    FROM bindings WHERE ownership='assigned'
)
"""

_DUPLICATES = """, grouped AS (
    SELECT address, context, scope, count(*) AS assignments, count(DISTINCT agent) AS agents,
           count(*) FILTER (WHERE state='up') AS up,
           count(DISTINCT agent) FILTER (WHERE state='up' AND NOT uncertain
               AND status IN ('preferred','deprecated','unknown')) AS up_agents,
           count(*) FILTER (WHERE status='duplicate') AS confirmed,
           bit_xor(hashtextextended(ROW(device_id,agent,if_index,member_port,state,status)::text,1)) AS membership,
           bool_or(live_id=%s) AS anchored,
           min(device_id) AS first_id, max(device_id) AS second_id, count(DISTINCT device_id) AS devices
    FROM evidence
    GROUP BY address,context,scope
    HAVING (bool_or(status='duplicate') OR min(agent)<>max(agent)) AND bool_or(matched)
), ignored_pairs AS MATERIALIZED ({ignores}), candidates AS MATERIALIZED (
    SELECT g.* FROM grouped g
    WHERE g.devices<>2 OR g.scope<>'' OR g.confirmed>0 OR NOT EXISTS (
        SELECT 1 FROM ignored_pairs i
        WHERE (i.address,i.context,i.first_id,i.second_id)=(g.address,g.context,g.first_id,g.second_id)
    )
), stats AS (
    SELECT count(*) AS total, count(*) FILTER (WHERE confirmed=0 AND up_agents>=2) AS priority,
           count(*) FILTER (WHERE confirmed>0) AS confirmed_total,
           count(*) FILTER (WHERE {tier}) AS filtered,
           -- Detect changes to group membership or rank between page requests.
           -- Exclude poll timestamps so a routine poll does not invalidate the list.
           bit_xor(hashtextextended(ROW(address,context,scope,confirmed,up_agents,up,assignments,membership)::text,0))
               FILTER (WHERE {tier}) AS revision
    FROM candidates
)
"""
# History stores the last observation, never used as a current owner or alert.
_HISTORY = """, remembered AS (
    INSERT INTO snmp_ipconflicthistory AS h (address,context,scope,last_seen,risk,members)
    SELECT c.address,c.context,c.scope,%s,
           CASE WHEN c.confirmed>0 THEN 'reported' WHEN c.up_agents>=2 THEN 'high' ELSE 'review' END,
           jsonb_agg(jsonb_build_object('device_id',r.device_id,'device',coalesce(nullif(d.name,''),d.ip),
               'device_ip',d.ip,'interface',coalesce(a.interface,b.interface,''),
               'snmp_context',a.context) ORDER BY r.device_id,r.live_id,r.backup_id)
    FROM candidates c JOIN evidence r USING (address,context,scope)
    JOIN devices_device d ON d.id=r.device_id
    LEFT JOIN snmp_snmpaddress a ON a.id=r.live_id
    LEFT JOIN snmp_routeentry b ON b.id=r.backup_id
    GROUP BY c.address,c.context,c.scope,c.confirmed,c.up_agents
    ORDER BY c.address,c.context,c.scope
    ON CONFLICT (address,context,scope) DO UPDATE
    SET last_seen=excluded.last_seen,risk=excluded.risk,members=excluded.members,resolved_at=NULL
    WHERE h.last_seen<excluded.last_seen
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
SELECT total,priority,confirmed_total,filtered,{check_pending} AS pending_possible FROM stats
"""

_DUPLICATE_PAGE = """, selected AS MATERIALIZED (
    SELECT * FROM candidates WHERE ({tier}) AND (%s OR anchored) AND (%s OR context=%s)
    ORDER BY confirmed DESC, up_agents DESC, up DESC, assignments DESC, address::inet, context, scope
    LIMIT %s OFFSET (SELECT least(%s, greatest(0,(filtered-1)/%s))*%s FROM stats)
), peers AS (
    SELECT r.*, s.confirmed, s.assignments, s.agents, s.up, s.up_agents,
           row_number() OVER (PARTITION BY r.address,r.context,r.scope,r.agent
                              ORDER BY (r.status='duplicate') DESC NULLS LAST, (r.state='up') DESC,
                                       r.device_id,r.live_id,r.backup_id) AS port_no
    FROM evidence r JOIN selected s USING (address,context,scope)
)
SELECT stats.*,p.*, {check_pending} AS pending_possible FROM stats LEFT JOIN peers p ON true
ORDER BY confirmed DESC,up_agents DESC,up DESC,assignments DESC,address::inet,context,scope,
         port_no,(status='duplicate') DESC NULLS LAST,(state='up') DESC,device_id,live_id,backup_id
"""


_NOT_ACTIVE = """NOT EXISTS (SELECT FROM candidates c
    WHERE (c.address,c.context,c.scope)=(h.address,h.context,h.scope))"""
# If a historical member switched to a different SNMP context, or this
# family was only partially read, absence is not verified. Legacy history
# without raw SNMP context falls back conservatively to its recorded scope.
_AUTHORITY_MATCH = """f.device_id=m.device_id
    AND f.ip_snapshot_context=coalesce(m.snmp_context,h.context)
    AND CASE family(h.address::inet)
        WHEN 4 THEN f.ip_v4_complete WHEN 6 THEN f.ip_v6_complete ELSE false END"""
_MEMBER_MISSING = f"""EXISTS (
    SELECT FROM jsonb_to_recordset(h.members) m(device_id bigint, device_ip text, snmp_context text)
    JOIN devices_device d ON d.id=m.device_id AND d.ip=m.device_ip
    JOIN snmp_devicesnmp s ON s.device_id=d.id AND s.enabled
    WHERE NOT EXISTS (SELECT FROM fresh_authority f WHERE {_AUTHORITY_MATCH})
)"""

# Keep the dashboard/quick indicator and detailed pending report on the
# same eligibility predicate, including exact ignore rules and replacement.
_PENDING_MEMBERS = f"""CROSS JOIN LATERAL (
    SELECT count(DISTINCT m.device_id) AS devices, min(m.device_id) AS first_id,
           max(m.device_id) AS second_id, bool_or(f.device_id IS NULL) AS missing,
           bool_and(d.id IS NOT NULL AND coalesce(s.enabled,false)) AS valid
    FROM jsonb_to_recordset(h.members) m(device_id bigint, device_ip text, snmp_context text)
    LEFT JOIN devices_device d ON d.id=m.device_id AND d.ip=m.device_ip
    LEFT JOIN snmp_devicesnmp s ON s.device_id=d.id
    LEFT JOIN fresh_authority f ON {_AUTHORITY_MATCH}
) p"""
_PENDING_VALID = f"""p.valid AND p.missing AND {_NOT_ACTIVE}
    AND NOT EXISTS (SELECT FROM devices_replacement x
        WHERE x.detected_at>h.last_seen
        AND h.members @> jsonb_build_array(jsonb_build_object('device_id',x.device_id)))
    AND (p.devices<>2 OR h.scope<>'' OR h.risk='reported' OR NOT EXISTS (
        SELECT FROM ignored_pairs i
        WHERE (i.address,i.context,i.first_id,i.second_id)=(h.address,h.context,p.first_id,p.second_id)))"""
_CHECK_PENDING = f"""EXISTS (
    SELECT FROM snmp_ipconflicthistory h {_PENDING_MEMBERS}
    WHERE h.resolved_at IS NULL AND {_PENDING_VALID}
)"""

# Only the whole-fleet worker may retire observations. A missing poll is
# never evidence of resolution, and a scoped report cannot rule out an owner.
_RESOLVE = f""", resolved AS (
    UPDATE snmp_ipconflicthistory h SET resolved_at=%s
    WHERE h.resolved_at IS NULL AND h.last_seen < %s
      AND {_NOT_ACTIVE} AND NOT {_MEMBER_MISSING}
)
"""


def _pending(cursor, statement, arguments, subnet, page, size, coverage):
    """Page unverified observations independently of all active counts and notifications."""
    history = IpConflictHistory.objects.filter(resolved_at__isnull=True)
    if subnet:
        history = history.alias(host_ip=Cast("address", GenericIPAddressField())).filter(_address_filter(subnet))
    saved, saved_args = history.query.sql_with_params()
    cursor.execute(statement + f""", pending AS MATERIALIZED (
        SELECT h.* FROM ({saved}) h
        {_PENDING_MEMBERS}
        WHERE {_PENDING_VALID}
    ), totals AS (SELECT count(*) AS n FROM pending)
    SELECT n,address,context,scope,last_seen,risk,members::text FROM totals LEFT JOIN (
        SELECT * FROM pending ORDER BY last_seen DESC,id DESC
        LIMIT %s OFFSET (SELECT least(%s,greatest(0,(n-1)/%s))*%s FROM totals)
    ) entries ON true ORDER BY last_seen DESC,id DESC
    """, (*arguments, *saved_args, size, page-1, size, size))
    rows = cursor.fetchall()
    total = rows[0][0]
    pages = max(1, (total + size - 1) // size)
    groups = [dict(address=a, context=c, scope=s, last_seen=t, previous_risk=r, members=json.loads(m))
              for _, a, c, s, t, r, m in rows if a]
    return dict(coverage=coverage, total=total, filtered=total, priority=0, confirmed_total=0,
                size=size, page=min(page, pages), pages=pages, groups=groups)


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
    description = reading.description if reading else (config.description if config else "")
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
        _snmp_context=reading.context if reading else None,
        polled_at=reading.polled_at if reading else None,
        backup_at=None if reading else (config.snapshot.captured_at if config else None),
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
    if states & {"admin-down", "down", "unknown"}:
        reasons.append("inactive or unknown ports")
    return (
        "Multiple devices claim this IP. Check "
        + (", ".join(reasons) or "address status and routing context")
        + "."
    )


def _valid_ignores():
    replaced = Replacement.objects.filter(detected_at__gt=OuterRef("created_at")).filter(
        Q(device_id=OuterRef("first_id")) | Q(device_id=OuterRef("second_id"))
    )
    return IpConflictIgnore.objects.filter(~Exists(replaced), first_ip=F("first__ip"), second_ip=F("second__ip"))


def _saved_report(tier, subnet, page, size, coverage):
    if tier == "ignored":
        rows = _valid_ignores().select_related("first", "second").order_by("-created_at", "-pk")
    else:
        rows = IpConflictHistory.objects.order_by("-last_seen", "-pk")
    if subnet:
        rows = rows.alias(host_ip=Cast("address", GenericIPAddressField())).filter(_address_filter(subnet))
    total = rows.count()
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    groups = []
    for row in rows[(page - 1) * size : page * size]:
        item = dict(address=row.address, context=row.context)
        if tier == "ignored":
            members = [dict(device_id=d.pk, device=d.name or d.ip, device_ip=d.ip, interface="")
                       for d in (row.first, row.second)]
            item.update(ignore_id=row.pk, ignored_at=row.created_at, members=members)
        else:
            item.update(last_seen=row.last_seen, previous_risk=row.risk, members=row.members, scope=row.scope)
        groups.append(item)
    return dict(coverage=coverage, total=total, filtered=total, priority=0, confirmed_total=0,
                size=size, page=page, pages=pages, groups=groups)


@transaction.atomic
def change_ignore(now, *, ignore_id=None, address=None, context="", device_ids=None, since=None, tier="all"):
    # Serialize rule changes with background publication so stale counts cannot
    # be republished after the notification cache is invalidated.
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [ANALYSIS_LOCK])
    if ignore_id is not None:
        rule = IpConflictIgnore.objects.filter(pk=ignore_id).first()
        if not rule:
            raise NotFound("This rule no longer exists")
        rule.delete()
    else:
        from domain.snmp.ip_query import parse_address_query

        members = list(Device.objects.select_for_update().filter(pk__in=device_ids).order_by("pk"))
        if len(members) != 2:
            raise Conflict("The devices changed. Refresh the report.")
        # An ignore can suppress live alerts. Always revalidate against SNMP.
        report = _compare(since, now, "", "all", 1, None, parse_address_query(address), 1, only_context=context)
        if not any(
            g["context"] == context and not g["scope"] and not g["confirmed"]
            and {m["device_id"] for m in g["members"]} == set(device_ids)
            for g in report["groups"]
        ):
            raise Conflict("This pair changed or a device reported a duplicate. Refresh the report.")
        first, second = members
        rule, _ = IpConflictIgnore.objects.update_or_create(
            address=address, context=context, first=first, second=second,
            defaults=dict(first_ip=first.ip, second_ip=second.ip, created_at=now),
        )
    IpAnalysis.objects.filter(pk=1).delete()
    return dict(address=rule.address, context=rule.context, devices=[rule.first_id, rule.second_id])


def _remember_visible(groups, now):
    # A short-lived conflict can be seen between two worker passes. Record
    # complete visible groups after the read-only snapshot. A delayed response
    # cannot overwrite a later observation. Order keys consistently for writers.
    observations = [
        dict(address=g["address"], context=g["context"], scope=g["scope"],
             risk="reported" if g["confirmed"] else "high" if g["up_agents"] >= 2 else "review",
             members=[{**{k: m[k] for k in ("device_id", "device", "device_ip", "interface")},
                       "snmp_context": m.get("_snmp_context")} for m in g["members"]])
        for g in groups
    ]
    with connection.cursor() as cursor:
        cursor.execute("""
            INSERT INTO snmp_ipconflicthistory AS h (address,context,scope,last_seen,risk,members)
            SELECT address,context,scope,%s,risk,members FROM jsonb_to_recordset(%s::jsonb)
                AS r(address text, context text, scope text, risk text, members jsonb)
            ORDER BY address,context,scope
            ON CONFLICT (address,context,scope) DO UPDATE
            SET last_seen=excluded.last_seen,risk=excluded.risk,members=excluded.members,resolved_at=NULL
            WHERE h.last_seen<excluded.last_seen
        """, [now, json.dumps(observations)])


def duplicate_ips(since, now, query, tier, page, group, subnet=None, size=GROUP_SIZE):
    standalone = connection.get_autocommit()
    with transaction.atomic():
        if standalone:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        report = _compare(since, now, query, tier, page, group, subnet, size)
    if not group and tier not in ("history", "pending", "ignored", "backup") and report["groups"]:
        _remember_visible(report["groups"], now)
    # Scope metadata belongs only to internal proof of absence, not search UI.
    for group in report["groups"]:
        for member in group["members"]:
            member.pop("_snmp_context", None)
            member.pop("snmp_context", None)
    return report


def duplicate_counts(since, now):
    """Read only the active group totals while the worker summary is unavailable."""
    return _compare(since, now, "", "all", 1, None, None, GROUP_SIZE, counts_only=True)


def _backup_bindings(backup, query, subnet, now):
    """Configuration-only review has no role in live evidence or publication."""
    from infrastructure.snmp.models import RouteEntry

    configs = RouteEntry.objects.filter(
        snapshot_id__in=backup.values("pk"), protocol="Interface IP", ownership__in=("assigned", "shared")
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
        device__snmp__poll_scope_valid=True,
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
        captured_at=F("snapshot__captured_at"),
        matched=match,
        pinned=Subquery(pinned.values("agent")[:1]),
    )
    return configs.query.sql_with_params()


def _compare(since, now, query, tier, page, group, subnet, size, *, publish=False, only_context=None, counts_only=False):
    from infrastructure.snmp.models import RouteEntry
    from infrastructure.snmp.route_report import backup_snapshots

    backup = backup_snapshots(now)
    if not publish and not counts_only:
        coverage = _coverage(_current(since, now))
        coverage["indexed"] = backup.count()
        coverage["analysis_at"] = IpAnalysis.objects.filter(pk=1).values_list("analyzed_at", flat=True).first()
        if tier in ("history", "ignored"):
            return _saved_report(tier, subnet, page, size, coverage)
    rows = _current(since, now)
    matched, device_match = _duplicate_match(query)
    if subnet:
        # An older inventory alias may carry the searched name but a different
        # address. Restrict evidence to current bindings, not alias discovery.
        if isinstance(device_match, Q):
            device_match = Exists(rows.filter(device_match, agent=OuterRef("agent"), context=OuterRef("context")))
        rows = _latest_assignments(rows, subnet)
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
        uncertain=Q(context="?") | Q(context__iexact="unknown") | Q(description__iregex=r"\manycast\M"),
        scope=Case(
            When(address__regex=r"^fe[89ab]", then=Concat("agent", Value(":"), Cast("if_index", CharField()))),
            default=Value(""),
            output_field=CharField(),
        ),
    )
    predicate = {
        "all": "true",
        "backup": "true",
        "pending": "true",
        "confirmed": "confirmed>0",
        "up": "confirmed=0 AND up_agents>=2",
        "risk": "confirmed>0 OR up_agents>=2",
        "other": "confirmed=0 AND up_agents<2",
    }[tier]
    if tier == "backup":
        evidence, sql, params = _BACKUP_EVIDENCE, "", ()
        fresh_sql, fresh_params = "", ()
        config_sql, config_params = _backup_bindings(backup, query, subnet, now)
    else:
        evidence = _LIVE_EVIDENCE
        sql, params = current.query.sql_with_params()
        fresh_sql, fresh_params = _fresh_authority(since, now).query.sql_with_params()
        config_sql, config_params = "", ()
    ignores, ignore_params = _valid_ignores().values("address", "context", "first_id", "second_id").query.sql_with_params()
    arguments = (*fresh_params, *params, *config_params, group, *ignore_params)
    with connection.cursor() as cursor:
        statement = (evidence + _DUPLICATES).format(current=sql, fresh_authority=fresh_sql,
                                                   configured=config_sql, tier=predicate, ignores=ignores)
        if tier == "pending":
            return _pending(cursor, statement, arguments, subnet, page, size, coverage)
        if counts_only:
            cursor.execute(statement + f"""
                SELECT total, priority, confirmed_total, {_CHECK_PENDING} AS pending_possible,
                       ARRAY(SELECT address FROM candidates WHERE confirmed>0 ORDER BY address LIMIT 2) reported,
                       ARRAY(SELECT address FROM candidates WHERE confirmed=0 AND up_agents>=2
                             ORDER BY address LIMIT 2) high
                FROM stats""", arguments)
            return dict(zip([f.name for f in cursor.description], cursor.fetchone()))
        if publish:
            cursor.execute(statement + _HISTORY + _RESOLVE + _PUBLISH_FINDINGS.format(check_pending=_CHECK_PENDING),
                           (*arguments, now, now, now))
            return dict(zip([f.name for f in cursor.description], cursor.fetchone()))
        check_pending = tier == "all" and not group
        cursor.execute(
            statement + _DUPLICATE_PAGE.format(tier=predicate, check_pending=_CHECK_PENDING if check_pending else "false"),
            (*arguments, not group, only_context is None, only_context, size, 0 if group else page - 1, size, size),
        )
        fields = [column.name for column in cursor.description]
        records = [dict(zip(fields, row)) for row in cursor.fetchall()]
    stats = records[0]
    coverage["pending_possible"] = stats["pending_possible"]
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
        item["reason"] = (
            "The same interface IP appears in multiple backups. Verify the dates, VRFs and live assignments."
            if tier == "backup" else _explanation(item)
        )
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
        "filtered": stats["filtered"],
        "revision": str(stats["revision"] or 0),
        "priority": stats["priority"],
        "confirmed_total": stats["confirmed_total"],
        "size": size,
        "page": min(page, pages),
        "pages": pages,
        "groups": selected,
        "detail": bool(group),
        "changed": bool(group and not selected),
    }


def _generation(since, now):
    """Version the evidence, including window crossings without a new write.

    Poll publication replaces the address rows atomically. Do not include
    unrelated telemetry or poll starts, which change much more frequently.
    The history and ignore tables also affect eligibility for pending status.
    """
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT bit_xor(hashtextextended(ROW(d.id,d.ip,d.created_at,s.enabled,s.last_status,
                s.poll_scope_valid,s.last_poll_at,s.last_poll_at BETWEEN %s AND %s,
                s.ip_v4_complete,s.ip_v6_complete,s.ip_snapshot_context,s.ip_authority_incomplete)::text,0)),
                (SELECT bit_xor(hashtextextended(ROW(id,xmin)::text,1)) FROM snmp_snmpaddress),
                (SELECT bit_xor(hashtextextended(ROW(id,xmin)::text,2)) FROM devices_replacement),
                (SELECT bit_xor(hashtextextended(ROW(id,xmin)::text,3)) FROM snmp_ipconflictignore),
                (SELECT bit_xor(hashtextextended(ROW(id,xmin)::text,4))
                 FROM snmp_ipconflicthistory WHERE resolved_at IS NULL)
            FROM devices_device d LEFT JOIN snmp_devicesnmp s ON s.device_id=d.id
        """, [since, now])
        return ":".join(str(v) for v in cursor.fetchone())


def current_summary(since, now):
    """Dashboard and operator bell share a snapshot, including any fallback.

    Never cache reads from a caller-owned transaction (it may roll back).
    Bound simultaneous rebuilds across workers, without serializing polls.
    """
    from django.core.cache import cache
    from infrastructure.snmp.models import IpConflict

    standalone = connection.get_autocommit()
    with transaction.atomic(), connection.cursor() as cursor:
        if standalone:
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        generation = _generation(since, now)
        result = IpAnalysis.objects.filter(pk=1, generation=generation,
                                           analyzed_at__range=(now-timedelta(minutes=3), now)).first()
        if result:
            examples = {}
            for risk, count in (("reported", result.confirmed), ("high", result.priority)):
                examples[risk] = list(IpConflict.objects.filter(risk=risk).order_by("address").values_list(
                    "address", flat=True)[:2]) if count else []
            return dict(total=result.total, priority=result.priority, confirmed_total=result.confirmed,
                        examples=examples, coverage={**result.coverage, "analyzed_at": result.analyzed_at,
                                                     "pending_possible": result.pending})

        key = "vault:dad:" + generation
        cached = cache.get(key) if standalone else None
        if cached and since <= cached["coverage"]["analyzed_at"] <= now:
            return cached
        cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [ANALYSIS_LOCK])
        if not cursor.fetchone()[0]:
            return {"state": "pending"}
        counts = duplicate_counts(since, now)
        counts["examples"] = {k: counts.pop(k) for k in ("reported", "high")}
        counts["coverage"] = {**device_coverage(since, now), "analyzed_at": now,
                              "pending_possible": counts["pending_possible"]}
        if standalone:
            cache.set(key, counts, 30)
        return counts


def analysis_tick():
    standalone = connection.get_autocommit()
    with transaction.atomic():
        if standalone:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        _publish_analysis()


def _publish_analysis():
    """Evaluate the entire fleet independently, even when no operator is signed in."""
    from infrastructure.snmp.services import _build_use_cases

    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [ANALYSIS_LOCK])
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
            generation=_generation(now - timedelta(minutes=minutes), now),
            coverage=device_coverage(now - timedelta(minutes=minutes), now),
            total=report["total"],
            priority=report["priority"],
            confirmed=report["confirmed_total"],
            pending=report["pending_possible"],
        ),
    )
