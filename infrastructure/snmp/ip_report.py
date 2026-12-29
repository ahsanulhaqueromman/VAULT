"""Fleet comparisons of current SNMP address evidence. Never polls a device."""
from django.db.models import Case, Count, F, Q, When, Window
from django.db.models.functions import RowNumber

from infrastructure.devices.models import Device, Replacement
from infrastructure.snmp.models import SnmpAddress

GROUP_SIZE = 5
MEMBER_SIZE = 10


def replace_addresses(device_id, device_ip, inventory, at):
    # Called under the same device lock and transaction as the SNMP poll.
    SnmpAddress.objects.filter(device_id=device_id).delete()
    if inventory:
        SnmpAddress.objects.bulk_create([
            SnmpAddress(device_id=device_id, device_ip=device_ip, agent=inventory.agent,
                        context=inventory.context, source=inventory.source, polled_at=at, **row)
            for row in inventory.rows
        ], batch_size=250)


def duplicate_ips(since, now, query, tier, page, group):
    rows = SnmpAddress.objects.filter(
        device_ip=F("device__ip"), device__snmp__enabled=True, device__snmp__last_status="OK",
        polled_at=F("device__snmp__last_poll_at"), polled_at__range=(since, now),
        polled_at__gte=F("device__created_at"),
    ).exclude(device_id__in=Replacement.objects.filter(detected_at__gt=F("device__snmp__last_poll_at")).values("device_id"))
    coverage = rows.aggregate(devices=Count("device_id", distinct=True), addresses=Count("pk"),
                              legacy=Count("device_id", filter=Q(source="ipAddrTable"), distinct=True))
    coverage["total"] = Device.objects.count()
    # An address occurs at most once per device in the IP-MIB. Do not count two
    # inventory aliases of one pinned management address as two observations.
    groups = rows.values("address", "context").annotate(
        count=Count("pk"), agents=Count("agent", distinct=True),
        up=Count("pk", filter=Q(state="up")),
    ).filter(agents__gte=2, agents=F("count"))
    if query:
        matches = (Q(address__icontains=query) | Q(device__name__icontains=query)
                   | Q(device_ip__icontains=query) | Q(interface__icontains=query)
                   | Q(aggregate__icontains=query) | Q(description__icontains=query))
        # Match a group without hiding the peers that did not match the search.
        groups = groups.alias(matches=Count("pk", filter=matches)).filter(matches__gt=0)
    stats = groups.aggregate(total=Count("*"), priority=Count("address", filter=Q(up__gte=2)))
    if tier == "up":
        groups = groups.filter(up__gte=2)
    elif tier == "other":
        groups = groups.filter(up__lt=2)
    total = {"up": stats["priority"], "other": stats["total"] - stats["priority"], "all": stats["total"]}[tier]
    if group:
        anchor = rows.filter(pk=group).values("address", "context").first()
        groups = groups.filter(**anchor) if anchor else groups.none()
        selected = list(groups[:1])
        pages = (selected[0]["count"] + MEMBER_SIZE - 1) // MEMBER_SIZE if selected else 1
    else:
        pages = max(1, (total + GROUP_SIZE - 1) // GROUP_SIZE)
        page = min(page, pages)
        selected = list(groups.order_by("-up", "-count", "address", "context")[(page-1)*GROUP_SIZE:page*GROUP_SIZE])
    page = min(page, pages)
    result = {"coverage": coverage, **stats, "page": page, "pages": pages, "groups": selected,
              "detail": bool(group), "changed": bool(group and not selected)}
    if not selected:
        return result
    by_key = {}
    condition = Q()
    for item in selected:
        item["members"] = []
        by_key[item["address"], item["context"]] = item
        condition |= Q(address=item["address"], context=item["context"])
    start = (page-1)*MEMBER_SIZE if group else 0
    members = rows.filter(condition).annotate(
        position=Window(RowNumber(), partition_by=["address", "context"],
                        order_by=[Case(When(state="up", then=0), default=1).asc(), F("device_id").asc()]))
    members = members.filter(position__gt=start, position__lte=start+MEMBER_SIZE).order_by("position")
    for row in members.values("address", "context", "id", "device_id", "device__name", "device_ip",
                              "interface", "description", "if_index", "state", "source", "polled_at",
                              "aggregate", "members", "member_count"):
        item = by_key[row.pop("address"), row.pop("context")]
        row["device"] = row.pop("device__name") or row["device_ip"]
        item["members"].append(row)
    # An inventory publication can race the two reads. Never display a singleton
    # as a duplicate or a stale Up total next to contradictory evidence.
    for item in selected:
        displayed = item["members"]
        if (len(displayed) != min(MEMBER_SIZE, item["count"] - start)
                or sum(m["state"] == "up" for m in displayed) != max(0, min(MEMBER_SIZE, item["up"] - start))):
            result.update(changed=True, groups=[])
            break
    return result
