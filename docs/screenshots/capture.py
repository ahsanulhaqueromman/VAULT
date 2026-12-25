"""Re-take the README screenshots (docs/screenshots/*.png) on a throwaway VAULT with made-up data.

Never run it against a real VAULT: "seed" adds sample devices, backups, RADIUS users and Session Log events.
Every name is invented and every address is from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, RFC 5737), so nothing real can end up in a picture.

    python docs/screenshots/capture.py seed            # empty databases, after migrate and radius_init
    python manage.py serve --no-background &           # no ping monitor: it would mark the made-up devices offline
    python manage.py syslog_receive --port 5514 &      # so Session Log shows a running receiver
    python docs/screenshots/capture.py shoot           # writes docs/screenshots/*.png (needs playwright + chromium)

The administrator is created by "seed"; set SHOTS_ADMIN_PASSWORD for it (default: a throwaway value).
"""
import os
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
BASE_URL = os.environ.get("SHOTS_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
ADMIN = os.environ.get("SHOTS_ADMIN_USERNAME", "noc-admin")
PASSWORD = os.environ.get("SHOTS_ADMIN_PASSWORD", "Screenshots-only-2026!")
WIDTH = 1400

DEVICES = [  # name, address, device type, backup result
    ("core-rtr-01", "192.0.2.1", "cisco_ios", "SUCCESS"),
    ("core-rtr-02", "192.0.2.2", "juniper_junos", "SUCCESS"),
    ("dist-sw-01", "192.0.2.11", "huawei", "SUCCESS"),
    ("dist-sw-02", "192.0.2.12", "huawei", "UNCHANGED"),
    ("access-sw-01", "198.51.100.21", "cisco_ios", "SUCCESS"),
    ("access-sw-02", "198.51.100.22", "hp_comware", "UNCHANGED"),
    ("access-sw-03", "198.51.100.23", "arista_eos", "SUCCESS"),
    ("edge-fw-01", "203.0.113.1", "fortinet", "SUCCESS"),
    ("border-mt-01", "203.0.113.9", "mikrotik_routeros", "FAILED"),
    ("olt-campus-01", "203.0.113.30", "huawei_smartax", "SUCCESS"),
]

CONFIG_V1 = """!
hostname dist-sw-01
!
vlan 10
 name STAFF
vlan 20
 name STUDENTS
!
interface GigabitEthernet0/0/1
 description uplink-to-core-rtr-01
 port link-type trunk
 port trunk allow-pass vlan 10 20
!
interface GigabitEthernet0/0/2
 description lab-room-2
 port link-type access
 port default vlan 20
!
ntp-service unicast-server 192.0.2.123
snmp-agent sys-info location Building-A
!
return
"""
CONFIG_V2 = CONFIG_V1.replace(
    "vlan 20\n name STUDENTS\n", "vlan 20\n name STUDENTS\nvlan 30\n name GUESTS\n").replace(
    " port trunk allow-pass vlan 10 20\n", " port trunk allow-pass vlan 10 20 30\n").replace(
    " description lab-room-2\n port link-type access\n port default vlan 20\n",
    " description guest-wifi-ap\n port link-type access\n port default vlan 30\n")


def django_setup():
    sys.path.insert(0, str(ROOT))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    import django
    django.setup()


def seed():
    django_setup()
    from django.utils import timezone
    from core.crypto import encrypt
    from infrastructure.accounts.models import User
    from infrastructure.backups import repositories as storage
    from infrastructure.backups.models import BackupLog, ConfigChange
    from infrastructure.commandlog.models import CommandEvent, SyslogSource
    from infrastructure.devices.models import Device
    from infrastructure.monitoring.models import PingHistory
    from infrastructure.radius import services as radius

    now = timezone.localtime()
    if not User.objects.filter(username=ADMIN).exists():
        User.objects.create_user(username=ADMIN, password=PASSWORD, role="admin")
    admin = User.objects.get(username=ADMIN)

    for i, (name, ip, kind, result) in enumerate(DEVICES):
        when = now - timedelta(hours=2, minutes=i * 3)
        device, _ = Device.objects.get_or_create(ip=ip, defaults=dict(
            name=name, device_type=kind, username="backup-ro", password=encrypt("not-a-real-password"),
            created_by=admin))
        if result == "FAILED":
            message = "SSH login failed: the device refused the username or password."
        else:
            text = CONFIG_V1.replace("dist-sw-01", name)
            first = storage.stage_backup(name, text, when - timedelta(days=14))
            storage.publish_staged(first)
            storage.finalize_backup(first)
            message = "No change since last backup" if result == "UNCHANGED" else f"New version saved as {first.rel}"
            if name == "dist-sw-01":            # a second, changed version: Configuration Backups shows the diff
                second = storage.stage_backup(name, CONFIG_V2, when)
                storage.publish_staged(second)
                storage.finalize_backup(second)
                ConfigChange.objects.create(ip=ip, name=name, file=second.rel, previous=first.rel, added=5,
                                            removed=3, changed_by="rafiq", at=when)
                message = f"Configuration changed; new version saved as {second.rel}"
        BackupLog.objects.create(ip=ip, name=name, status=result, message=message, ts=when)
        Device.objects.filter(pk=device.pk).update(last_status=result, last_run=when)

    for hours in range(24, 0, -1):
        PingHistory.objects.create(ts=now - timedelta(hours=hours), total=len(DEVICES),
                                   up=len(DEVICES) - (1 if hours % 7 else 2), avg_ms=round(2.4 + (hours % 5) * 0.3, 1))

    nas = [("192.0.2.1", "core-rtr-01", "cisco"), ("192.0.2.11", "dist-sw-01", "huawei"),
           ("198.51.100.21", "access-sw-01", "cisco"), ("203.0.113.1", "edge-fw-01", "fortinet"),
           ("203.0.113.9", "border-mt-01", "mikrotik")]
    from infrastructure.radius.models import Nas
    for ip, short, vendor in nas:
        if not Nas.objects.filter(nasname=ip).exists():
            radius.create_nas(ip, short, vendor, radius.generate_secret(), "sample device")
    users = [("rafiq", "super-admin", []), ("nusrat", "read-write", ["192.0.2.11", "198.51.100.21"]),
             ("tanvir", "read-only", []), ("farhana", "read-write", ["203.0.113.1"]),
             ("imran", "read-only", ["192.0.2.1", "192.0.2.11"]), ("sadia", "super-admin", ["203.0.113.9"])]
    from infrastructure.radius.models import RadCheck
    for username, level, devices in users:
        if not RadCheck.objects.filter(username=username).exists():
            radius.create_user(username, "Sample-password-2026", level, devices, allow_all=not devices)
    radius.set_user_active("tanvir", False)

    events = [  # minutes ago, device, user, from, kind, command
        (95, "192.0.2.11", "rafiq", "198.51.100.200", "login", ""),
        (94, "192.0.2.11", "rafiq", "198.51.100.200", "command", "display current-configuration"),
        (92, "192.0.2.11", "rafiq", "198.51.100.200", "command", "system-view"),
        (91, "192.0.2.11", "rafiq", "198.51.100.200", "change", "vlan 30"),
        (90, "192.0.2.11", "rafiq", "198.51.100.200", "change", "name GUESTS"),
        (88, "192.0.2.11", "rafiq", "198.51.100.200", "change", "port trunk allow-pass vlan 10 20 30"),
        (86, "192.0.2.11", "rafiq", "198.51.100.200", "logout", ""),
        (60, "192.0.2.1", "nusrat", "198.51.100.201", "login", ""),
        (59, "192.0.2.1", "nusrat", "198.51.100.201", "command", "show ip interface brief"),
        (57, "192.0.2.1", "nusrat", "198.51.100.201", "command", "show logging"),
        (55, "192.0.2.1", "nusrat", "198.51.100.201", "logout", ""),
        (40, "203.0.113.9", "tanvir", "198.51.100.202", "login-failed", ""),
        (12, "203.0.113.1", "farhana", "198.51.100.203", "login", ""),
        (11, "203.0.113.1", "farhana", "198.51.100.203", "command", "get system status"),
        (3, "203.0.113.1", "farhana", "198.51.100.203", "command", "show firewall policy"),
    ]
    vendor_of = {"192.0.2.11": "huawei", "192.0.2.1": "cisco", "203.0.113.9": "mikrotik", "203.0.113.1": "fortinet"}
    for minutes, device_ip, user, src, kind, command in events:
        CommandEvent.objects.create(received_at=now - timedelta(minutes=minutes), device_ip=device_ip,
                                    username=user, source_ip=src, kind=kind, command=command,
                                    vendor=vendor_of[device_ip])
    for device_ip, short in [(ip, short) for ip, short, _ in nas]:
        count = sum(1 for e in events if e[1] == device_ip)
        SyslogSource.objects.update_or_create(ip=device_ip, defaults=dict(
            first_seen=now - timedelta(days=3), last_seen=now - timedelta(minutes=2), received=40 + count * 9,
            recognized=count, hostname=short))
    print(f"Seeded {len(DEVICES)} devices, {len(users)} RADIUS users and {len(events)} Session Log events.")


def shoot():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport={"width": WIDTH, "height": 900}, device_scale_factor=1)
        context.add_init_script("localStorage.setItem('dbms_theme', 'light')")
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))

        page.goto(f"{BASE_URL}/login")
        page.locator("#username").fill(ADMIN)
        page.locator("#password").fill(PASSWORD)
        page.locator("#submitBtn").click()
        page.wait_for_url("**/dashboard", timeout=20000)

        def settle():
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)                # charts and counters animate in

        page.locator("#dashStatus").wait_for(state="visible", timeout=20000)
        settle()
        page.screenshot(path=str(OUT / "dashboard.png"))

        page.goto(f"{BASE_URL}/backups")
        settle()
        compare = page.get_by_text("Compare with previous").first
        if compare.count() == 0:                       # versions sit in a folded device card: open it first
            page.get_by_text("dist-sw-01").first.click()
            settle()
        page.get_by_text("Compare with previous").first.click()
        settle()
        page.screenshot(path=str(OUT / "configuration-backups.png"))

        page.goto(f"{BASE_URL}/radius/users")
        settle()
        page.screenshot(path=str(OUT / "radius-users.png"))

        page.goto(f"{BASE_URL}/radius/commands")
        settle()
        page.screenshot(path=str(OUT / "session-log.png"))

        browser.close()
        if errors:
            print("Browser errors:", *errors, sep="\n  ")
    print("Screenshots written to", OUT)


if __name__ == "__main__":
    {"seed": seed, "shoot": shoot}.get((sys.argv[1:] or [""])[0], lambda: sys.exit(__doc__))()
