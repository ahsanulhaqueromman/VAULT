"""Preview or stage a device allow-list on an installed VAULT server.

Use --inventory to migrate a matching legacy snapshot to live Device Inventory.
Only the service account loads Django. No device connections or service restarts.
"""
import argparse
import codecs
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


KEY = "DBMS_ALLOWED_NETWORKS"
BACKUPS = Path("/var/backups/vault")

# Use the installed application's database and guard, even when this script is run
# from a newer checkout. Never resolve a hostname or return device credentials.
PROBE = """
import ipaddress, json, sys
from django.conf import settings
from core import netguard
from infrastructure.devices.repositories import DjangoDeviceRepository
from infrastructure.backups.models import BackupJob

candidate = json.load(sys.stdin)
if candidate is not None:
    settings.ALLOWED_DEVICE_NETWORKS = candidate  # this one-off preview process only
hosts = sorted(DjangoDeviceRepository().existing_ips())
options = {}
if settings.ALLOWED_DEVICE_NETWORKS == ["inventory"] and hasattr(netguard, "batch_policy"):
    options["policy"] = netguard.batch_policy(hosts)
blocked = 0
for host in hosts:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        continue
    if not netguard.resolve_allowed_host(host, **options) or not netguard.resolve_ping_target(host, **options):
        blocked += 1
print(json.dumps(dict(hosts=hosts, networks=settings.ALLOWED_DEVICE_NETWORKS,
                      blocked=blocked, busy=BackupJob.objects.filter(finished=False).exists())))
"""


def plan(state):
    if not state["hosts"]:
        raise ValueError("Device Inventory is empty.")
    addresses = set()
    for host in state["hosts"]:
        try:
            address = ipaddress.ip_address(host)
            if "%" in host:
                raise ValueError
        except ValueError:
            raise ValueError("Review hostnames, invalid or scoped addresses in Device Inventory first.") from None
        addresses.add(getattr(address, "ipv4_mapped", None) or address)
    if state["blocked"]:
        raise ValueError(f"VAULT already rejects {state['blocked']} inventory targets. Review them first.")
    entries = [f"{a}/{a.max_prefixlen}" for a in sorted(addresses, key=lambda a: (a.version, int(a)))]
    # Linux limits the size of each variable inherited by ping/fping.
    if len(",".join(entries)) > 120_000:
        raise ValueError("Too many addresses for one environment variable. Review management CIDRs manually.")
    return entries


def updated_env(original, entries):
    text = original.decode("utf-8-sig")
    pattern = re.compile(r"^[ \t]*(?:export[ \t]+)?" + KEY + r"[ \t]*=[^\r\n]*", re.M)
    line = KEY + "=" + ",".join(entries)
    changed, matches = pattern.subn(line, text)
    if matches > 1:
        raise ValueError(f"Multiple {KEY} assignments. Resolve them manually.")
    if not matches:
        newline = "\r\n" if "\r\n" in text else "\n"
        changed = text + ("" if not text or text.endswith("\n") else newline) + line + newline
    return changed.encode("utf-8-sig" if original.startswith(codecs.BOM_UTF8) else "utf-8")


def replace_env(path, expected, content, metadata):
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    staged = Path(tmp.name)
    try:
        with tmp:
            tmp.write(content)
            tmp.flush()
            os.fchown(tmp.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(tmp.fileno(), stat.S_IMODE(metadata.st_mode))
            os.fsync(tmp.fileno())
        if path.is_symlink() or path.read_bytes() != expected:
            raise ValueError("Concurrent .env edit detected. Check the file before retrying.")
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


def restrict(path, manage, apply, inventory=False):
    def probe(candidate=None):
        return json.loads(manage("shell", "--no-imports", "-c", PROBE, input=json.dumps(candidate)))

    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o037:
        raise ValueError("Expected a regular root-owned .env with mode 0640 or stricter.")
    original = path.read_bytes()
    state = probe()
    if state["networks"] == ["inventory"]:
        print("Live Device Inventory is already configured. No settings changed.")
        return
    entries = plan(state)
    if state["networks"] == entries and not inventory:
        print("The exact policy is already configured.")
        return
    if state["networks"] != entries and any(ipaddress.ip_network(n, strict=False).prefixlen for n in state["networks"]):
        raise ValueError("An explicit network policy exists. Review it manually before changing it.")
    candidate = ["inventory"] if inventory else entries
    updated = updated_env(original, candidate)
    if apply and state["busy"]:
        raise ValueError("An unfinished backup exists. Wait for it to complete.")
    expected = dict(state, networks=candidate)
    if probe(candidate) != expected:
        raise ValueError("Inventory changed or the proposed policy could not be verified.")
    print(f"Checked {len(state['hosts'])} devices for SSH, SNMP and ping. {len(entries)} exact IPs.")
    if not apply:
        print("Preview only. Re-run with --apply when backups are idle.")
        return
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=BACKUPS, prefix="env-before-networks-", delete=False) as backup:
        backup.write(original)
        backup.flush()
        os.fsync(backup.fileno())
    print(f"Private settings backup saved in {backup.name}")
    replace_env(path, original, updated, metadata)
    try:
        # A new process must load the exact policy from disk and accept every target.
        if probe() != expected:
            raise ValueError("Inventory, backup status or effective device policy changed during verification.")
        report = manage("check", "--deploy")
        if "vault.W004" in report or "vault.W005" in report:
            raise ValueError("Django still reports an invalid or unrestricted device policy.")
    except BaseException:
        replace_env(path, updated, original, metadata)
        print("Verification failed. Original .env restored.")
        raise
    print("Verified. No service restarted. Activate at the next planned VAULT restart while backups are idle.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Back up and atomically update the installed .env")
    parser.add_argument("--inventory", action="store_true", help="Switch a matching snapshot to live inventory")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run with sudo.")

    def unit(prop):
        return subprocess.check_output(["systemctl", "show", "vault", "-p", prop, "--value"], text=True).strip()

    user, app = unit("User"), Path(unit("WorkingDirectory"))
    if not user or user in ("root", "0") or not app.is_absolute() or app == Path("/"):
        parser.error("Expected a VAULT service account and working directory.")
    if "DBMS_" in unit("Environment") or unit("EnvironmentFiles") or "DBMS_" in unit("PassEnvironment"):
        parser.error("Review systemd environment overrides before editing .env.")

    def manage(*command, input=None):
        result = subprocess.run(
            ["sudo", "-u", user, "-H", str(app / ".venv/bin/python"), "manage.py", *command],
            cwd=app, text=True, timeout=120, input=input, capture_output=True,
        )
        if command[0] == "check":
            report = result.stdout + result.stderr
            print(report.rstrip())
            result.check_returncode()
            return report
        if result.returncode:
            raise ValueError("Could not read the installed inventory. Check the database and service account.")
        return result.stdout

    restrict(app / ".env", manage, args.apply, args.inventory)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Stopped: {error}") from None
