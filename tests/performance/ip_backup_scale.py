"""Run through manage.py shell on a migrated, disposable local vault_scale_* database."""
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.test import override_settings
from django.utils import timezone
from domain.snmp.ip_query import parse_address_query
from infrastructure.backups.models import RecoveryPoint
from infrastructure.devices.models import Device
from infrastructure.snmp.ip_report import search_ips, duplicate_ips
from infrastructure.snmp.models import RouteSnapshot
from infrastructure.snmp.route_report import index_backup

cfg = settings.DATABASES["default"]
if not cfg["NAME"].startswith("vault_scale_") or not (
    cfg["HOST"] in ("localhost", "127.0.0.1") or cfg["HOST"].startswith("/tmp/")
) or Device.objects.exists():
    raise RuntimeError("Requires an empty isolated local vault_scale_* database")

with TemporaryDirectory() as folder, override_settings(BACKUP_DIR=Path(folder)), transaction.atomic():
    for i in (1, 2):
        dev = Device.objects.create(ip=f"192.0.2.{i}", name=f"fixture-{i}", device_type="cisco_ios")
        root = Path(folder) / dev.name
        root.mkdir()
        path = root / "config.txt"
        with path.open("w") as stream:
            if i == 1:
                for _ in range(8192):
                    stream.write("! " + "x" * 4094 + "\n")
                for n in range(100_001):
                    stream.write(f"ip route {IPv4Address(0x0A000000+n)}/32 192.0.2.254\n")
            stream.write("ntp server 203.0.113.8\ninterface Vlan100\n ipv6 address 2001:db8::55/64\n")
        digest = sha256(path.read_bytes()).hexdigest()
        path.with_suffix(".txt.sha256").write_text(f"{digest}  config.txt\n")
        now = timezone.now()
        point = RecoveryPoint.objects.create(device=dev, ip=dev.ip, folder=root.name, file=path.name,
                                             captured_at=now, collected_at=now, state="verified")
        start = perf_counter()
        index_backup(point)
        count = RouteSnapshot.objects.get(device=dev, status="ready").entries.count()
        print(f"{path.stat().st_size} bytes, {count} entries, {perf_counter()-start:.2f}s", flush=True)
        assert count == (100_003 if i == 1 else 2)
        assert sha256(path.read_bytes()).hexdigest() == digest
    now = timezone.now()
    since = now - timedelta(minutes=35)
    for text, count in (("10.1.134.160", 1), ("203.0.113.8", 2), ("2001:db8::55", 2), ("10.0.0.0/8", 100_001)):
        start = perf_counter()
        result = search_ips(since, now, parse_address_query(text), 1, 10, False, include_config=True)
        assert result["count"] == count, result["counts"]
        print(f"{text} matches={count}, {perf_counter()-start:.3f}s", flush=True)
    assert duplicate_ips(since, now, "", "all", 1, None)["total"] == 0
    assert duplicate_ips(since, now, "", "backup", 1, None)["total"] == 1
    transaction.set_rollback(True)
