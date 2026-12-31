"""Fleet route evidence: background only collection and database-only search."""

from datetime import timedelta
from functools import wraps
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import logging
import json
from tempfile import SpooledTemporaryFile

from django.conf import settings
from django.db import connection, transaction
from django.db.models import (
    BigIntegerField,
    BooleanField,
    CharField,
    Count,
    Exists,
    F,
    Func,
    GenericIPAddressField,
    OuterRef,
    Q,
    Subquery,
    Value,
)
from django.db.models.functions import Cast, Upper, NullIf
from django.utils import timezone

from core.exceptions import ApiError
from domain.snmp.config_inventory import indexed_inventory, port_key, safe
from domain.snmp.route_inventory import RouteFact
from infrastructure.backups import recovery, repositories as storage
from infrastructure.backups.models import RecoveryPoint
from infrastructure.devices.models import Device, Replacement, PortReading
from infrastructure.snmp.models import RouteEntry, RouteSnapshot

logger = logging.getLogger("dbms")
BACKUP_INDEX_VERSION = 2
MAX_BACKUP_BYTES = 128 * 1024 * 1024
# Allow for Fernet base64 expansion and envelope metadata.
MAX_STORED_BYTES = (MAX_BACKUP_BYTES * 4 // 3) + 4096
MAX_BACKUP_ROUTES = 1_000_000
BACKUP_BATCH = 100
READY = ("ready", "ipv4-only", "empty")


def _single_worker(lock_id):
    """Serialise batches across processes without a transaction during device I/O."""

    def decorate(tick):
        @wraps(tick)
        def guarded():
            with connection.cursor() as cur:
                cur.execute("SELECT pg_try_advisory_lock(%s)", [lock_id])
                if not cur.fetchone()[0]:
                    return
            try:
                return tick()
            finally:
                with connection.cursor() as cur:
                    cur.execute("SELECT pg_advisory_unlock(%s)", [lock_id])

        return guarded

    return decorate


def _valid_points(folder=None):
    replaced = Replacement.objects.filter(
        device_id=OuterRef("device_id"), detected_at__gt=OuterRef("collected_at")
    )
    collisions = (
        RecoveryPoint.objects.filter(device__ip=F("ip"))
        .values(key=Upper("folder"))
        .annotate(n=Count("device_id"))
        .filter(n__gt=1)
        .values("key")
    )
    if folder:
        collisions = collisions.filter(key=Upper(Value(folder)))
    return (
        RecoveryPoint.objects.filter(
            ~Exists(replaced), device__ip=F("ip"), collected_at__gte=F("device__created_at")
        )
        .alias(folder_key=Upper("folder"))
        .exclude(folder_key__in=collisions)
        .exclude(state__in=("missing", "mismatch", "invalid", "empty", "incomplete", "unreadable"))
    )


def _entry_values(row):
    net = ipaddress.ip_network(row.prefix, strict=True)
    # All producers share this boundary. The next-hop index casts to inet,
    # which accepts an address without its IPv6 zone identifier.
    hop, _, zone = row.next_hop.partition("%")
    interface = row.interface or zone
    details = {k: safe(v) if isinstance(v, str) else v for k, v in row.details.items()}
    start = ipaddress.ip_address(details["first"]) if "first" in details else net.network_address
    end = ipaddress.ip_address(details["last"]) if "last" in details else net.broadcast_address
    return (
        str(net), net.prefixlen, net.version, int(start), int(end), json.dumps(details),
        details.get("fixed"), row.ownership, port_key(interface), row.protocol[:40],
        row.context[:128], interface[:120], hop[:45], safe(row.description)[:255],
        row.route_key[:512],
    )


def _entries(rows, source):
    seen = set()
    for row in rows:
        if source == "snmp":
            key = (row.prefix, row.protocol, row.context, row.interface, row.next_hop, row.route_key)
            if key in seen:
                continue
            seen.add(key)
        yield _entry_values(row)


@transaction.atomic
def publish(device_id, ip, source, status, rows, captured_at, *, context="", folder="", file="", staged=None):
    """Publish a complete bounded snapshot atomically; no old rows on a failed reading."""
    dev = Device.objects.select_for_update().filter(pk=device_id, ip=ip).first()
    if (
        dev is None
        or Replacement.objects.filter(device_id=device_id, detected_at__gt=captured_at).exists()
        and source == "snmp"
    ):
        return False
    snapshot, _ = RouteSnapshot.objects.select_for_update().get_or_create(
        device=dev,
        source=source,
        defaults={"device_ip": ip, "captured_at": captured_at, "checked_at": timezone.now(), "status": status},
    )
    if source == "snmp" and snapshot.captured_at > captured_at:
        return False
    snapshot.device_ip = ip
    snapshot.captured_at = captured_at
    snapshot.checked_at = timezone.now()
    snapshot.context = context
    snapshot.status = status
    snapshot.folder = folder
    snapshot.file = file
    if source == "backup":
        snapshot.index_version = BACKUP_INDEX_VERSION
    snapshot.save()
    snapshot.entries.all().delete()
    if status in READY:
        # COPY streams normalized rows into the same atomic replacement. No
        # per-row ORM objects or very large multi-value INSERT statements.
        values = map(json.loads, staged) if staged is not None else _entries(rows, source)
        with connection.cursor() as cursor, cursor.copy("""
            COPY snmp_routeentry (snapshot_id, prefix, prefix_length, family, start, "end",
                details, fixed_bits, ownership, port_key, protocol, context, interface,
                next_hop, description, route_key) FROM STDIN
        """) as writer:
            for entry in values:
                writer.write_row((snapshot.pk, *entry))
    return True


class _BindingBuffer:
    """Replay pending interface facts after VRF and sharing metadata is known."""

    def __init__(self, stream):
        self.stream = stream
        self.count = 0

    def append(self, row):
        self.count += 1
        if self.count > MAX_BACKUP_ROUTES:
            raise ValueError("Too many interface assignments")
        self.stream.write(json.dumps(vars(row)) + "\n")

    def __iter__(self):
        self.stream.seek(0)
        for line in self.stream:
            yield RouteFact(**json.loads(line))


def _stage_backup(plain, vendor, staged):
    count = 0
    with SpooledTemporaryFile(max_size=2 * 1024 * 1024, mode="w+t", encoding="utf-8") as pending:
        facts = indexed_inventory(plain, vendor, bindings=_BindingBuffer(pending))
        for count, row in enumerate(facts, 1):
            if count > MAX_BACKUP_ROUTES:
                raise ValueError("Backup exceeds occurrence budget")
            staged.write(json.dumps(_entry_values(row)) + "\n")
    staged.seek(0)
    return "ready" if count else "no-prefixes"


def index_backup(point):
    identity = dict(ip=point.ip, folder=point.folder, file=point.file, captured_at=point.captured_at)
    with recovery.try_folder_read(point.folder) as acquired:
        if not acquired or not _valid_points(point.folder).filter(device_id=point.device_id, **identity).exists():
            return
        # Parse before locking the device. Only masked, normalized rows spill
        # to a private temporary file. Never publish a partial parse.
        with SpooledTemporaryFile(max_size=2 * 1024 * 1024, mode="w+t", encoding="utf-8") as staged:
            try:
                path = storage.resolve(point.folder, point.file)
                if path.stat().st_size > MAX_STORED_BYTES:
                    raise ValueError("Backup exceeds stored size budget")
                verified, _, plain = storage.checked_snapshot(path)
                if verified not in ("verified", "unverified") or plain is None or len(plain) > MAX_BACKUP_BYTES:
                    raise ValueError("Backup integrity or size check failed")
                status = _stage_backup(plain, point.device.device_type, staged)
                del plain
            except (OSError, ApiError, ValueError, IndexError, OverflowError):
                status = "failed"
                logger.warning("Backup route indexing unavailable for device %s", point.device_id)
            if _valid_points(point.folder).filter(device_id=point.device_id, **identity).exists():
                publish(
                    point.device_id, point.ip, "backup", status, (), point.captured_at,
                    folder=point.folder, file=point.file, staged=staged,
                )


@transaction.atomic
def _record_index_failure(point):
    # A failed COPY rolls back the entire publish transaction. In a fresh
    # transaction, record a retry deadline only for the still-current file.
    if not Device.objects.select_for_update().filter(pk=point.device_id, ip=point.ip).exists():
        return
    identity = dict(folder=point.folder, file=point.file, captured_at=point.captured_at)
    if not _valid_points(point.folder).filter(device_id=point.device_id, ip=point.ip, **identity).exists():
        return
    snapshot, _ = RouteSnapshot.objects.update_or_create(
        device_id=point.device_id, source="backup",
        defaults=dict(**identity, device_ip=point.ip, checked_at=timezone.now(), status="failed",
                      index_version=BACKUP_INDEX_VERSION),
    )
    snapshot.entries.all().delete()


@_single_worker(0x5641554C544942)
def backup_route_tick():
    """Bounded incremental indexing; no original backup files modified."""
    matching = RouteSnapshot.objects.filter(
        device_id=OuterRef("device_id"),
        source="backup",
        index_version=BACKUP_INDEX_VERSION,
        device_ip=OuterRef("ip"),
        folder=OuterRef("folder"),
        file=OuterRef("file"),
        captured_at=OuterRef("captured_at"),
    ).filter(
        Q(status__in=("ready", "no-prefixes"))
        | Q(status="failed", checked_at__gte=timezone.now() - timedelta(minutes=15))
    )
    for point in (
        _valid_points().filter(~Exists(matching)).select_related("device").order_by("device_id")[:BACKUP_BATCH]
    ):
        try:
            index_backup(point)
        except Exception:
            # Never log exception text containing raw configuration material.
            logger.warning("IP indexing interrupted for device %s", point.device_id)
            try:
                _record_index_failure(point)
            except Exception:
                logger.warning("Could not record IP indexing failure for device %s", point.device_id)


@_single_worker(0x5641554C544952)
def route_poll_tick():
    """Bounded concurrent background batches. Select due devices before credentials."""
    from infrastructure.scheduling.selectors import get_setting
    from infrastructure.snmp.services import _build_use_cases
    from infrastructure.snmp.client import UdpSnmpClient
    from core.netguard import batch_policy

    if get_setting("snmp_poll_on") != "1":
        return
    from infrastructure.snmp.models import DeviceSnmp

    now = timezone.now()
    interval = settings.ROUTE_POLL_MINUTES
    checked = RouteSnapshot.objects.filter(
        source="snmp", device_id=OuterRef("device_id"), device_ip=OuterRef("device__ip")
    ).values("checked_at")[:1]
    status_q = RouteSnapshot.objects.filter(
        source="snmp", device_id=OuterRef("device_id"), device_ip=OuterRef("device__ip")
    ).values("status")[:1]
    due = DeviceSnmp.objects.filter(enabled=True, last_status="OK").annotate(
        route_checked=Subquery(checked), route_status=Subquery(status_q)
    )
    ids = list(
        due.filter(
            Q(route_checked__isnull=True)
            | Q(route_checked__lt=now - timedelta(minutes=interval))
            | Q(
                route_status__in=("no-profile", "failed", "incomplete"),
                route_checked__lt=now - timedelta(minutes=15),
            )
        )
        .order_by(F("route_checked").asc(nulls_first=True), "device_id")
        .values_list("device_id", flat=True)[: settings.ROUTE_BATCH]
    )
    if not ids:
        return
    targets = _build_use_cases().due_targets(ids)
    # Credentials may have changed after the last successful inventory poll.
    # Record unavailable attempts so the earliest device IDs cannot monopolise
    # every batch and starve the rest of the fleet.
    absent = set(ids) - {device_id for device_id, _ in targets}
    for device_id, ip in Device.objects.filter(pk__in=absent).values_list("id", "ip"):
        publish(device_id, ip, "snmp", "no-profile", (), now)
    if not targets:
        return
    client = UdpSnmpClient(policy=batch_policy(t.ip for _, t in targets))
    labels = {}
    for port in PortReading.objects.filter(device_id__in=ids, polled_at__gte=now - timedelta(minutes=60)).values(
        "device_id", "index", "name", "description"
    ):
        labels.setdefault(port["device_id"], {})[port["index"]] = (port["name"], port["description"])

    def read(pair):
        device_id, target = pair
        began = timezone.now()
        try:
            status, rows = client.poll_routes(target, labels.get(device_id, {}))
        except Exception:
            status, rows = "failed", ()
        return device_id, target, began, status, rows

    with ThreadPoolExecutor(
        max_workers=min(settings.ROUTE_WORKERS, len(targets)), thread_name_prefix="vault-route"
    ) as pool:
        # Bound completed snapshots waiting for database publication to one worker batch.
        width = settings.ROUTE_WORKERS
        for start in range(0, len(targets), width):
            for device_id, target, began, status, rows in pool.map(read, targets[start:start + width]):
                publish(device_id, target.ip, "snmp", status, rows, began, context=target.context_name)


def _snapshots(now, minutes):
    """Reject stale/failed/replaced live snapshots, and obsolete backup pointers."""
    age = settings.ROUTE_POLL_MINUTES + max(30, settings.ROUTE_POLL_MINUTES // 10)
    replacement = Replacement.objects.filter(
        device_id=OuterRef("device_id"), detected_at__gt=OuterRef("captured_at")
    )
    live = RouteSnapshot.objects.filter(
        source="snmp",
        status__in=READY,
        device_ip=F("device__ip"),
        device__snmp__enabled=True,
        device__snmp__last_status="OK",
        captured_at__range=(now - timedelta(minutes=age), now),
        captured_at__gte=F("device__created_at"),
    ).filter(~Exists(replacement))
    point = _valid_points().filter(
        device_id=OuterRef("device_id"),
        ip=OuterRef("device_ip"),
        folder=OuterRef("folder"),
        file=OuterRef("file"),
        captured_at=OuterRef("captured_at"),
    )
    backup = RouteSnapshot.objects.filter(
        source="backup", status="ready", device_ip=F("device__ip"), captured_at__lte=now
    ).filter(Exists(point))
    return live, backup


class InetOverlap(Func):
    template = "(%(expressions)s)"
    arg_joiner = " && "
    output_field = BooleanField()


BGP = ("BGP", "BGP Neighbor")
REFERENCES = ("Access List", "Prefix List", "Route Policy", "Firewall Rule", "NAT", "IP literal")


def matching_routes(query, now, minutes, *, destinations_only=False):
    live, backup = _snapshots(now, minutes)
    eligible = RouteEntry.objects.filter(
        Q(snapshot_id__in=live.values("pk")) | Q(snapshot_id__in=backup.values("pk"))
    )
    net = query.target
    if destinations_only:
        eligible = eligible.filter(prefix_length__gt=0, protocol__in=("Static", *BGP))
    else:
        eligible = eligible.alias(hop_ip=Cast(NullIf("next_hop", Value("")), GenericIPAddressField()))
    match = Q()
    if net:
        overlap = InetOverlap(Cast("prefix", GenericIPAddressField()), Cast(Value(str(net)), GenericIPAddressField()))
        match = Q(overlap, family=net.version, start__lte=int(net.broadcast_address), end__gte=int(net.network_address))
        # For non-contiguous ACL wildcards, only bits fixed in BOTH masks must agree.
        if net.version == 4 and not destinations_only:
            bits = F("fixed_bits").bitand(int(net.netmask))
            eligible = eligible.alias(
                fixed_start=Cast("start", BigIntegerField()).bitand(bits),
                fixed_query=bits.bitand(int(net.network_address)),
            )
            match &= Q(fixed_bits__isnull=True) | Q(fixed_start=F("fixed_query"))
        if not destinations_only:
            match |= Q(hop_ip__range=(str(net.network_address), str(net.broadcast_address)))
    if query.suffix:
        suffix = query.suffix_text
        eligible = eligible.alias(
            destination=Func(Cast("prefix", GenericIPAddressField()), function="HOST", output_field=CharField())
        )
        match |= Q(family=4, prefix_length__gt=0, destination__endswith=suffix)
        if not destinations_only:
            match |= Q(next_hop__endswith=suffix)
            match |= Q(family=4, details__first__endswith=suffix) | Q(family=4, details__last__endswith=suffix)
    return eligible.filter(match), live, backup


def _prefix_policy_relation(row, requested, net):
    """Inspect a single explicit IOS-style prefix-list rule, not the whole policy.

    The masked source line is already indexed, so old backups need no reindex.
    Other grammars are still searchable as scope evidence, not evaluated rules.
    """
    from domain.snmp.route_inventory import _words

    words = _words(row.details.get("line", ""))
    low = [word.lower() for word in words]
    if len(low) < 5 or low[:2] not in (["ip", "prefix-list"], ["ipv6", "prefix-list"]):
        return "Policy scope (rule not evaluated)"
    try:
        pos = next(i for i, value in enumerate(low[3:], 3) if value in ("permit", "deny"))
        if ipaddress.ip_network(words[pos + 1], strict=False) != net:
            return "Policy scope (rule not evaluated)"
        options = low[pos + 2:]
        if len(options) % 2 or any(key not in ("ge", "le") for key in options[::2]):
            return "Policy scope (rule not evaluated)"
        bounds = {key: int(value) for key, value in zip(options[::2], options[1::2])}
        minimum = bounds.get("ge", net.prefixlen)
        maximum = bounds.get("le", net.max_prefixlen if "ge" in bounds else net.prefixlen)
        if not net.prefixlen <= minimum <= maximum <= net.max_prefixlen:
            return "Policy scope (rule not evaluated)"
    except (StopIteration, IndexError, ValueError):
        return "Policy scope (rule not evaluated)"
    if requested.subnet_of(net) and minimum <= requested.prefixlen <= maximum:
        return "Prefix rule matches queried prefix"
    if requested.overlaps(net) and max(minimum, requested.prefixlen, net.prefixlen) <= maximum:
        return "Policy scope (more-specific prefixes may match)"
    return "Policy scope (queried prefix does not match rule)"


def serialize_route(row, query, *, destinations_only=False):
    snap = row.snapshot
    net = ipaddress.ip_network(row.prefix)
    requested = query.target
    overlaps = requested is not None and net.version == requested.version and net.overlaps(requested)
    details = row.details.copy()
    ip = details.get("first", str(net.network_address))
    length = details.get("length", net.prefixlen)
    kind = (
        "configured"
        if row.protocol == "Interface IP"
        else "bgp"
        if row.protocol in BGP
        else "reference"
        if row.protocol in REFERENCES
        else "route"
    )
    match = ""
    if details.get("last"):
        length = None
    elif kind == "configured":
        match = "Configured interface"
    elif row.protocol == "IP literal":
        length = None
        match = "Literal only · line " + str(details["number"])
    elif not overlaps:
        match = "Suffix match"
    else:
        match = (
            "Exact prefix"
            if net == requested
            else "Covering route"
            if requested.subnet_of(net) and kind == "route"
            else "Covering prefix"
            if requested.subnet_of(net)
            else "More-specific prefix"
        )
    if row.protocol == "Prefix List" and overlaps:
        match = _prefix_policy_relation(row, requested, net)
    elif row.protocol in REFERENCES and net.prefixlen == 0 and not details.get("last"):
        match = "Broad policy scope (not address ownership)"
    if not destinations_only and row.next_hop and (
        (requested and ipaddress.ip_address(row.next_hop) in requested)
        or (query.suffix and row.next_hop.endswith(query.suffix_text))
    ):
        match = "Destination and next hop" if overlaps else "Next hop"
    backup = snap.source == "backup"
    return {
        "device_id": snap.device_id,
        "device": snap.device.name or snap.device_ip,
        "device_ip": snap.device_ip,
        "vendor": snap.device.device_type,
        "interface": row.interface,
        "protocol": row.protocol,
        "outgoing_interface": row.interface if kind == "route" else "",
        "details": details,
        "address": ip,
        "prefix_length": length,
        "description": row.description if backup else "",
        "context": row.context,
        "state": "backup" if backup else "installed",
        "kind": kind,
        "polled_at": None if backup else snap.captured_at,
        "source": snap.source,
        "backup_at": snap.captured_at if backup else None,
        **({} if destinations_only else {"next_hop": row.next_hop}),
        "relation": match,
    }
