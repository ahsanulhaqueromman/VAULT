"""Backup configuration indexing and database-only route search."""

from datetime import timedelta
from functools import wraps
import ipaddress
import logging
import json
import shutil
import tempfile
from tempfile import SpooledTemporaryFile
from time import monotonic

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
from infrastructure.devices.models import Device, Replacement
from infrastructure.snmp.models import RouteEntry, RouteSnapshot

logger = logging.getLogger("dbms")
BACKUP_INDEX_VERSION = 2
# Hard safety ceilings; the default settings remain conservative. An operator
# can raise the per-file budget without having to alter code or a valid backup.
MAX_BACKUP_BYTES = 256 * 1024 * 1024
MAX_BACKUP_ROUTES = 3_000_000
MAX_STAGE_BYTES = 4096 * 1024 * 1024
STAGING_DISK_RESERVE_BYTES = 256 * 1024 * 1024
BACKUP_BATCH = 100
BACKUP_BATCH_SECONDS = 60
LIMIT_FAILURES = ("limit-size", "limit-facts", "limit-staging", "invalid-backup")
UNUSABLE_RECOVERY_STATES = ("missing", "mismatch", "invalid", "empty", "incomplete", "unreadable")


class IndexBudgetExceeded(ValueError):
    """Only fixed reason codes are logged, never source configuration text."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _fact_limit():
    return min(MAX_BACKUP_ROUTES, settings.IP_BACKUP_MAX_FACTS)


class _StagingBudget:
    """Account for the combined normalized and deferred-binding spill files."""
    def __init__(self):
        self.limit = min(MAX_STAGE_BYTES, settings.IP_BACKUP_STAGE_BYTES)
        self.used = 0
        self.check_at = 2 * 1024 * 1024

    def write(self, stream, value):
        line = json.dumps(value).encode("utf-8") + b"\n"
        total = self.used + len(line)
        if total > self.limit:
            raise IndexBudgetExceeded("limit-staging")
        if total >= self.check_at:
            # Don't fill the disk during staging. The reserve also leaves room
            # for other processes; COPY and the database still require space.
            if shutil.disk_usage(tempfile.gettempdir()).free < STAGING_DISK_RESERVE_BYTES:
                raise IndexBudgetExceeded("limit-staging")
            self.check_at = total + 8 * 1024 * 1024
        stream.write(line)
        self.used = total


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


def _valid_points(folder=None, *, include_unusable=False):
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
    points = (
        RecoveryPoint.objects.filter(
            ~Exists(replaced), device__ip=F("ip"), collected_at__gte=F("device__created_at")
        )
        .alias(folder_key=Upper("folder"))
        .exclude(folder_key__in=collisions)
    )
    return points if include_unusable else points.exclude(state__in=UNUSABLE_RECOVERY_STATES)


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


@transaction.atomic
def publish(device_id, ip, status, rows, captured_at, *, folder, file, staged=None):
    """Publish a complete bounded snapshot atomically; no old rows on a failed reading."""
    dev = Device.objects.select_for_update().filter(pk=device_id, ip=ip).first()
    if dev is None:
        return False
    snapshot, _ = RouteSnapshot.objects.select_for_update().get_or_create(
        device=dev,
        source="backup",
        defaults={"device_ip": ip, "captured_at": captured_at, "checked_at": timezone.now(), "status": status},
    )
    snapshot.device_ip = ip
    snapshot.captured_at = captured_at
    snapshot.checked_at = timezone.now()
    snapshot.context = ""
    snapshot.status = status
    snapshot.folder = folder
    snapshot.file = file
    snapshot.index_version = BACKUP_INDEX_VERSION
    snapshot.save()
    snapshot.entries.all().delete()
    if status == "ready":
        # COPY streams normalized rows into the same atomic replacement. No
        # per-row ORM objects or very large multi-value INSERT statements.
        values = map(json.loads, staged) if staged is not None else map(_entry_values, rows)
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

    def __init__(self, stream, budget):
        self.stream = stream
        self.count = 0
        self.budget = budget

    def append(self, row):
        self.count += 1
        if self.count > _fact_limit():
            raise IndexBudgetExceeded("limit-facts")
        self.budget.write(self.stream, vars(row))

    def __iter__(self):
        self.stream.seek(0)
        for line in self.stream:
            yield RouteFact(**json.loads(line))


def _stage_backup(plain, vendor, staged):
    count = 0
    budget = _StagingBudget()
    limit = _fact_limit()
    with SpooledTemporaryFile(max_size=2 * 1024 * 1024, mode="w+b") as pending:
        facts = indexed_inventory(plain, vendor, bindings=_BindingBuffer(pending, budget))
        for count, row in enumerate(facts, 1):
            if count > limit:
                raise IndexBudgetExceeded("limit-facts")
            budget.write(staged, _entry_values(row))
    staged.seek(0)
    return "ready" if count else "no-prefixes"


def index_backup(point):
    identity = dict(ip=point.ip, folder=point.folder, file=point.file, captured_at=point.captured_at)
    with recovery.try_folder_read(point.folder) as acquired:
        if not acquired or not _valid_points(point.folder).filter(device_id=point.device_id, **identity).exists():
            return
        # Parse before locking the device. Only masked, normalized rows spill
        # to a private temporary file. Never publish a partial parse.
        with SpooledTemporaryFile(max_size=2 * 1024 * 1024, mode="w+b") as staged:
            plain_limit = min(MAX_BACKUP_BYTES, settings.IP_BACKUP_MAX_BYTES)
            # Allow Fernet base64 expansion and envelope metadata. Bound the
            # actual read as well as the stat check in case an external actor
            # replaces the file between them.
            stored_limit = (plain_limit * 4 // 3) + 4096
            try:
                path = storage.resolve(point.folder, point.file)
                if path.stat().st_size > stored_limit:
                    raise IndexBudgetExceeded("limit-size")
                verified, _, plain = storage.checked_snapshot(path, max_stored_bytes=stored_limit)
                if verified == "too-large" or (plain is not None and len(plain) > plain_limit):
                    raise IndexBudgetExceeded("limit-size")
                if verified not in ("verified", "unverified") or plain is None:
                    raise IndexBudgetExceeded("invalid-backup")
                status = _stage_backup(plain, point.device.device_type, staged)
            except IndexBudgetExceeded as exc:
                status = exc.code
            except (OSError, ApiError, ValueError, IndexError, OverflowError):
                status = "failed"
            finally:
                # Do not retain the plaintext during database publication,
                # including the failed parse path.
                plain = None
            if status not in ("ready", "no-prefixes"):
                logger.warning("Backup route indexing unavailable for device %s (%s)", point.device_id, status)
            if _valid_points(point.folder).filter(device_id=point.device_id, **identity).exists():
                publish(
                    point.device_id, point.ip, status, (), point.captured_at,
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
    now = timezone.now()
    same_file = RouteSnapshot.objects.filter(
        device_id=OuterRef("device_id"),
        source="backup",
        index_version=BACKUP_INDEX_VERSION,
        device_ip=OuterRef("ip"),
        folder=OuterRef("folder"),
        file=OuterRef("file"),
        captured_at=OuterRef("captured_at"),
    )
    matching = same_file.filter(
        Q(status__in=("ready", "no-prefixes"))
        | Q(status="failed", checked_at__gte=now - timedelta(minutes=15))
        | Q(status__in=LIMIT_FAILURES, checked_at__gte=now - timedelta(hours=1))
    )
    # Process new backups before retrying expensive failed files, and yield
    # after the time budget between files instead of occupying the worker with
    # an arbitrarily long batch. Individual complete snapshots remain atomic.
    points = (_valid_points().filter(~Exists(matching)).select_related("device")
              .annotate(last_index_attempt=Subquery(same_file.values("checked_at")[:1]))
              .order_by(F("last_index_attempt").asc(nulls_first=True), "device_id")[:BACKUP_BATCH])
    deadline = monotonic() + BACKUP_BATCH_SECONDS
    for point in points:
        try:
            index_backup(point)
        except Exception:
            # Never log exception text containing raw configuration material.
            logger.warning("IP indexing interrupted for device %s", point.device_id)
            try:
                _record_index_failure(point)
            except Exception:
                logger.warning("Could not record IP indexing failure for device %s", point.device_id)
        if monotonic() >= deadline:
            break


def _current_backup_snapshots(now):
    point = _valid_points().filter(
        device_id=OuterRef("device_id"),
        ip=OuterRef("device_ip"),
        folder=OuterRef("folder"),
        file=OuterRef("file"),
        captured_at=OuterRef("captured_at"),
    )
    return RouteSnapshot.objects.filter(
        source="backup", device_ip=F("device__ip"), captured_at__lte=now
    ).filter(Exists(point))


def backup_snapshots(now):
    """Only current, valid recovery points can supply indexed evidence."""
    return _current_backup_snapshots(now).filter(status="ready")


def backup_index_status_counts(now):
    """Failure reasons are current-file only; a superseded success/failure is not evidence."""
    counts = dict(_current_backup_snapshots(now).order_by()
                  .values("status").annotate(count=Count("pk")).values_list("status", "count"))
    totals = _valid_points(include_unusable=True).filter(captured_at__lte=now).aggregate(
        usable=Count("pk", filter=~Q(state__in=UNUSABLE_RECOVERY_STATES)),
        invalid=Count("pk", filter=Q(state__in=UNUSABLE_RECOVERY_STATES)),
    )
    return index_failures(counts, totals)


def index_failures(counts, totals):
    not_indexed = totals["usable"] - sum(counts.values())
    counts.pop("ready", None)
    if not_indexed > 0:
        counts["not-indexed"] = not_indexed
    if totals["invalid"]:
        counts["invalid-recovery"] = totals["invalid"]
    return counts


class InetOverlap(Func):
    template = "(%(expressions)s)"
    arg_joiner = " && "
    output_field = BooleanField()


BGP = ("BGP", "BGP Neighbor")
REFERENCES = ("Access List", "Prefix List", "Route Policy", "Firewall Rule", "NAT", "IP literal")


def matching_routes(query, now, *, destinations_only=False):
    backup = backup_snapshots(now)
    eligible = RouteEntry.objects.filter(snapshot_id__in=backup.values("pk"))
    return matching_entries(eligible, query, destinations_only=destinations_only), backup


def matching_entries(eligible, query, *, destinations_only):
    """Apply fact predicates. Callers must also enforce current snapshot identity."""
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
    return eligible.filter(match)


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
    # The destination-only search is the compact UI contract. Keep the indexed
    # evidence intact, but do not transfer configuration or diagnostic metadata.
    if destinations_only:
        kind = "bgp" if row.protocol in BGP else "route"
        return {
            "device_id": snap.device_id,
            "device": snap.device.name or snap.device_ip,
            "device_ip": snap.device_ip,
            "protocol": row.protocol,
            "address": str(net.network_address),
            "prefix_length": net.prefixlen,
            "description": row.description,
            "state": "backup",
            "kind": kind,
            "polled_at": None,
            "source": snap.source,
            "backup_at": snap.captured_at,
            "verification": row.verification,
        }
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
    if row.next_hop and (
        (requested and ipaddress.ip_address(row.next_hop) in requested)
        or (query.suffix and row.next_hop.endswith(query.suffix_text))
    ):
        match = "Destination and next hop" if overlaps else "Next hop"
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
        "description": row.description,
        "context": row.context,
        "state": "backup",
        "kind": kind,
        "polled_at": None,
        "source": snap.source,
        "backup_at": snap.captured_at,
        "next_hop": row.next_hop,
        "relation": match,
    }
