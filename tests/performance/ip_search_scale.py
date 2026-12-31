"""Explicit isolated benchmark, never part of installed/demo application data.
Run: manage.py shell < tests/performance/ip_search_scale.py
Requires an empty, disposable loopback PostgreSQL DB named vault_scale_*.
"""

from datetime import timedelta
from ipaddress import IPv4Address, IPv6Address, ip_network
from time import perf_counter
from django.conf import settings
from django.db import connection
from django.utils import timezone
from domain.snmp.ip_query import parse_address_query
from infrastructure.devices.models import Device
from infrastructure.backups.models import RecoveryPoint
from infrastructure.snmp.models import DeviceSnmp, SnmpAddress, RouteEntry, RouteSnapshot
from infrastructure.snmp.ip_report import search_ips, duplicate_ips

cfg = settings.DATABASES["default"]
if (
    not cfg["NAME"].startswith("vault_scale_")
    or cfg.get("HOST") not in ("127.0.0.1", "localhost")
    or Device.objects.exists()
):
    raise RuntimeError("Scale benchmark requires an EMPTY disposable local vault_scale_* database")
now = timezone.now()
N = 30000
began = perf_counter()
for offset in range(0, N, 1000):
    devices = Device.objects.bulk_create(
        [
            Device(
                name=f"fixture-{i:05d}",
                ip=str(IPv4Address(int(IPv4Address("10.200.0.1")) + i)),
                device_type="cisco_ios",
                created_at=now - timedelta(hours=1),
            )
            for i in range(offset, offset + 1000)
        ],
        batch_size=500,
    )
    DeviceSnmp.objects.bulk_create(
        [DeviceSnmp(device=d, enabled=True, last_status="OK", last_poll_at=now) for d in devices], batch_size=500
    )
    snapshots = RouteSnapshot.objects.bulk_create(
        [
            RouteSnapshot(device=d, source="snmp", device_ip=d.ip, captured_at=now, checked_at=now, status="ready")
            for d in devices
        ],
        batch_size=500,
    )
    RecoveryPoint.objects.bulk_create(
        [
            RecoveryPoint(
                device=d,
                ip=d.ip,
                folder=d.name,
                file="config.txt",
                collected_at=now,
                captured_at=now,
                state="verified",
            )
            for d in devices
        ],
        batch_size=500,
    )
    configs = RouteSnapshot.objects.bulk_create(
        [
            RouteSnapshot(
                device=d,
                source="backup",
                device_ip=d.ip,
                captured_at=now,
                checked_at=now,
                status="ready",
                folder=d.name,
                file="config.txt",
            )
            for d in devices
        ],
        batch_size=500,
    )
    addresses = []
    routes = []
    for i, (d, s) in enumerate(zip(devices, snapshots), start=offset):
        for j, addr in enumerate(
            (
                str(IPv4Address(int(IPv4Address("10.0.0.1")) + i)),
                str(IPv6Address(int(IPv6Address("2001:db8:1::1")) + i)),
                "198.51.100.7" if i % 100 == 0 else str(IPv4Address(int(IPv4Address("172.16.0.1")) + i)),
            )
        ):
            addresses.append(
                SnmpAddress(
                    device=d,
                    device_ip=d.ip,
                    agent=d.ip,
                    context="",
                    address=addr,
                    prefix_length=64 if ":" in addr else 24,
                    source="ipAddressTable",
                    if_index=j + 1,
                    port_key=f"fixture-port-{j + 1}",
                    interface=f"fixture-port-{j + 1}",
                    state="up",
                    address_status="preferred",
                    polled_at=now,
                )
            )
        for addr, category in (
            (str(IPv4Address(int(IPv4Address("100.64.0.1")) + i // 2)), "Interface IP"),
            ("203.0.113.45", "Access List"),
        ):
            n = int(IPv4Address(addr))
            routes.append(
                RouteEntry(
                    snapshot=configs[i - offset],
                    prefix=addr + "/32",
                    prefix_length=32,
                    family=4,
                    start=n,
                    end=n,
                    protocol=category,
                    interface="Vlan5",
                    port_key="vlan5",
                    ownership="assigned" if category == "Interface IP" else "",
                )
            )
        for prefix, protocol in (
            (str(IPv4Address(int(IPv4Address("10.0.0.0")) + i * 256)) + "/24", "Static"),
            (str(IPv6Address(int(IPv6Address("2001:db8::")) + i * (2**80))) + "/48", "BGP"),
            ("0.0.0.0/0", "Static"),
        ):
            net = ip_network(prefix, strict=True)
            routes.append(
                RouteEntry(
                    snapshot=s,
                    prefix=str(net),
                    prefix_length=net.prefixlen,
                    family=net.version,
                    start=int(net.network_address),
                    end=int(net.broadcast_address),
                    protocol=protocol,
                )
            )
    SnmpAddress.objects.bulk_create(addresses, batch_size=500)
    RouteEntry.objects.bulk_create(routes, batch_size=500)
with connection.cursor() as cur:
    for table in (
        "devices_device",
        "snmp_devicesnmp",
        "snmp_snmpaddress",
        "snmp_routesnapshot",
        "snmp_routeentry",
        "backups_recoverypoint",
    ):
        cur.execute("ANALYZE " + table)
print(
    f"Seeded {Device.objects.count()} devices, {SnmpAddress.objects.count()} addresses, {RouteEntry.objects.count()} routes in {perf_counter() - began:.2f}s",
    flush=True,
)
window = now - timedelta(minutes=35)
for text in ("100.64.0.1", "10.0.0.25", "2001:db8:1::/64", "10.0.0.0/24", "198.51.100.7"):
    assert parse_address_query(text)
    for n in range(3):
        start = perf_counter()
        result = search_ips(window, now, parse_address_query(text), 1, 10, False)
        print(
            f"SEARCH {text} {n + 1} {perf_counter() - start:.4f}s matches={result['count']} returned={len(result['rows'])}",
            flush=True,
        )
for n in range(3):
    start = perf_counter()
    result = duplicate_ips(window, now, "", "all", 1, None)
    print(
        f"DUPLICATES {n + 1} {perf_counter() - start:.4f}s groups={result['total']} priority={result['priority']}",
        flush=True,
    )

assert result["total"] == 1 and result["priority"] == 1

# The operator UI asks for configured interfaces separately from SNMP bindings.
start = perf_counter()
result = search_ips(window, now, parse_address_query("100.64.0.1"), 1, 10, False, include_config=True)
assert result["count"] == result["counts"]["configured"] == 2 and result["interfaces"] == 0
print(f"BACKUP SEARCH {perf_counter() - start:.4f}s matches={result['count']}", flush=True)
start = perf_counter()
result = duplicate_ips(window, now, "", "backup", 1, None)
assert result["total"] == N // 2 and not result["priority"] and not result["confirmed_total"]
print(f"BACKUP REVIEW {perf_counter() - start:.4f}s groups={result['total']}", flush=True)

from infrastructure.snmp.ip_report import analysis_tick
from infrastructure.snmp.models import IpConflict

start = perf_counter()
analysis_tick()
assert IpConflict.objects.count() == 1
print(f"BACKGROUND {perf_counter() - start:.4f}s findings={IpConflict.objects.count()}", flush=True)
