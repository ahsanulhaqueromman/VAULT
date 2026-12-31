"""RADIUS / AAA - business layer: users, access levels, devices (NAS) and the FreeRADIUS restart.

Every change to the `radius` database (see infrastructure/radius/repositories.py), the same one FreeRADIUS reads. Reads are in selectors.py.
"""
import ipaddress
import logging
import secrets
import shlex
import subprocess
import threading

from django.conf import settings
from django.db import connections, transaction
from django.db.models import Q

from core.nthash import nt_hash
from core.sha512crypt import sha512_crypt
from domain.radius import rules
from domain.shared.errors import Conflict, NotFound

from infrastructure.radius import selectors
from infrastructure.radius.models import (ALL_DEVICES, NO_DEVICE, AuditLog, Nas, NasRole, RadCheck, RadGroupReply,
                     RadUserGroup, UserDevice, UserGrant, RadPostAuth)
from infrastructure.radius.repositories import DB
from infrastructure.radius.selectors import DISABLED_ROW, PASSWORD_ATTRS, is_single_ip

logger = logging.getLogger("dbms")

# "This user may log in on these switches only" is one row per switch in dbms_user_nas (or ALL_DEVICES = "*"
# for unrestricted users). FreeRADIUS checks it with the fail-closed dbms_device_limit policy
# (deploy/radius/dbms_device_limit), which compares rows with '*' or Packet-Src-IP-Address. No rows = deny.


# access level -> vendor attributes returned to the device.
# ":=" REPLACES a value set earlier in the request: a FreeRADIUS "users"/"authorize" DEFAULT entry or
# another module that already put e.g. Huawei-Exec-Privilege = 15 in the reply would otherwise win, because
# "=" only adds an attribute that is not there yet (a read-only user then got super-admin on Huawei).
# Cisco-AVPair stays "+=": it is multi-valued and a device may need several pairs.
PROFILES, LEVELS, VENDORS = rules.PROFILES, rules.LEVELS, rules.VENDORS     # domain/radius/rules.py
MAX_NAS_BATCH = rules.MAX_NAS_BATCH


def audit(actor, action, target="", detail="", ip=None):
    """Secret disclosure can still be stopped. Do not report completed mutations as undone."""
    try:
        AuditLog.objects.create(actor=actor[:150], action=action[:40], target=target[:200],
                                detail=detail[:300], ip=ip or None)
    except Exception as exc:
        # Database exceptions can contain parameter values. Keep only the action and failure class.
        logger.error("RADIUS audit unavailable for %s (%s)", action, type(exc).__name__)
        if action == "nas.secret.view":
            from domain.shared.errors import Unavailable
            raise Unavailable("Audit storage is unavailable. The shared secret was not displayed.") from None


# rejected logins are kept 24 hours whatever the retention setting (selectors.REJECTED_KEEP); accepted ones follow it


def prune_old_logins(now=None):
    """Delete old device logins from radpostauth. Rejected ones (every result but Access-Accept) are deleted when
    they are older than 24 hours, whatever the setting. Accepted ones follow Settings > "Keep logs and backup files
    for": Forever deletes none, 12 / 24 / 48 months deletes those older than that, like every other log.
    Runs every hour from the background threads, in slices so FreeRADIUS can keep writing. A server without the
    RADIUS database skips it. Returns the number of rows removed."""
    from django.db import DatabaseError
    from django.utils import timezone

    from infrastructure.scheduling.selectors import retention_cutoff

    now = now or timezone.now()
    cutoff = retention_cutoff(now)
    slices = []
    if cutoff is not None:                   # Forever: accepted logins are never deleted
        slices.append(RadPostAuth.objects.filter(reply="Access-Accept", authdate__lt=cutoff))
    removed = 0
    try:
        selectors._login_columns()
        expiry = selectors._db_clock(now - selectors.REJECTED_KEEP)
        with connections[DB].cursor() as cursor:
            # The delete and tally share one statement and snapshot, even with multiple workers.
            while True:
                cursor.execute("""
                    WITH batch AS (
                        SELECT id FROM radpostauth WHERE reply IS DISTINCT FROM 'Access-Accept'
                          AND authdate < %s LIMIT 5000 FOR UPDATE SKIP LOCKED
                    ), removed AS (
                        DELETE FROM radpostauth p USING batch b WHERE p.id=b.id RETURNING p.authdate
                    ), saved AS (
                        INSERT INTO radius_rejected_minute (minute, attempts, checkpoint)
                        SELECT date_trunc('minute', authdate), count(*), false FROM removed GROUP BY 1 ORDER BY 1
                        ON CONFLICT (minute) DO UPDATE SET attempts =
                            radius_rejected_minute.attempts + excluded.attempts
                    ) SELECT count(*) FROM removed
                """, [expiry])
                count = cursor.fetchone()[0]
                removed += count
                if count < 5000:
                    break
            # Mark the first fully covered minute even during quiet periods.
            cursor.execute("""INSERT INTO radius_rejected_minute (minute, attempts, checkpoint)
                VALUES (date_trunc('minute', %s::timestamp) + interval '1 minute', 0, true)
                ON CONFLICT (minute) DO UPDATE SET checkpoint=true""", [expiry])
            cursor.execute("DELETE FROM radius_rejected_minute WHERE minute < %s",
                           [expiry - timezone.timedelta(days=30)])
        for rows in slices:
            while True:
                ids = list(rows.values_list("id", flat=True)[:5000])
                if not ids:
                    break
                removed += RadPostAuth.objects.filter(id__in=ids).delete()[0]
    except DatabaseError:
        logger.warning("Authentication Audit retention skipped: the RADIUS database is not reachable")
        return removed
    if removed:
        logger.info("Authentication Audit: removed %s old device logins", removed)
    return removed


def prune_old_admin_log(now=None):
    """Delete RADIUS admin log rows (radius_auditlog) older than Settings > "Keep logs and backup files for"
    (Forever = keep all). Runs once a day, in slices. A server without the RADIUS database skips it."""
    from django.db import DatabaseError

    from infrastructure.scheduling.selectors import retention_cutoff

    cutoff = retention_cutoff(now)
    if cutoff is None:
        return 0
    removed = 0
    try:
        while True:
            ids = list(AuditLog.objects.filter(created_at__lt=cutoff).values_list("id", flat=True)[:5000])
            if not ids:
                break
            removed += AuditLog.objects.filter(id__in=ids).delete()[0]
    except DatabaseError:
        logger.warning("RADIUS admin log retention skipped: the RADIUS database is not reachable")
    if removed:
        logger.info("RADIUS admin log: removed %s entries older than the retention period", removed)
    return removed


def hash_password(password):
    """(attribute, value) of the SHA-512-crypt for a password ("$6$<salt>$<hash>", 5000 rounds), the
    Crypt-Password FreeRADIUS checks PAP logins against (SSH / Telnet on most network devices). Slow on purpose:
    a leaked radius database cannot be guessed through at GPU speed, as the single SHA-256 used before could."""
    return "Crypt-Password", sha512_crypt(password)


def password_rows(password):
    """Every radcheck row stored for a password. The password itself is never stored:
    - Crypt-Password (SHA-512-crypt) answers PAP logins;
    - NT-Password (NT hash, MD4) answers MS-CHAP / MS-CHAPv2, which MikroTik RouterOS uses for its
      management logins. An NT hash is unsalted, so the radius database and its backups must stay private.
    A user saved before this change keeps the old SSHA2-256-Password until the password is set again."""
    return [hash_password(password), ("NT-Password", nt_hash(password))]


def seed_groups():
    """Create/refresh the group reply attributes from PROFILES."""
    with transaction.atomic(using=DB):
        RadGroupReply.objects.filter(groupname__in=PROFILES.keys()).delete()
        for group, attrs in PROFILES.items():
            for attr, op, val in attrs:
                RadGroupReply.objects.create(groupname=group, attribute=attr, op=op, value=val)


def _set_password(username, password):
    RadCheck.objects.filter(username=username, attribute__in=PASSWORD_ATTRS).delete()
    for attr, val in password_rows(password):        # Crypt-Password first: PAP uses the first password row it finds
        RadCheck.objects.create(username=username, attribute=attr, op=":=", value=val)


def _effective_ips(devices, types, by_role):
    """The addresses a user may log in on: the devices picked one by one plus every device of the picked types."""
    ips = list(devices)
    for t in types:
        ips += by_role.get(t.lower(), [])
    return list(dict.fromkeys(ips))


def _write_effective(username, access, by_role):
    """Rewrite the user's dbms_user_nas rows (what FreeRADIUS checks) from their grants."""
    UserDevice.objects.filter(username=username).delete()
    if not access["devices"] and not access["types"]:
        UserDevice.objects.create(username=username, nasname=ALL_DEVICES if access.get("allow_all") else NO_DEVICE)
        return
    ips = _effective_ips(access["devices"], access["types"], by_role) or [NO_DEVICE]
    UserDevice.objects.bulk_create([UserDevice(username=username, nasname=ip) for ip in ips], batch_size=2000)


def _set_access(username, devices, types, *, allow_all=False):
    """Empty grants deny access unless the administrator explicitly chose all devices.
    A type also covers devices of that type added later (resync_devices)."""
    from infrastructure.shared.db_locks import advisory_xact_lock
    with advisory_xact_lock(0x52414453, using=DB):
        UserGrant.objects.filter(username=username).delete()
        access = {"allow_all": allow_all, "devices": list(dict.fromkeys(devices)),
                  "types": list(dict.fromkeys(selectors.canonical_role(t) for t in types))}
        UserGrant.objects.bulk_create(
            [UserGrant(username=username, kind=UserGrant.TYPE, value=t) for t in access["types"]]
            + [UserGrant(username=username, kind=UserGrant.DEVICE, value=ip) for ip in access["devices"]])
        _write_effective(username, access, selectors.nas_by_role())


def resync_devices(nasnames):
    """After these devices were added, removed or changed type: update dbms_user_nas for THESE addresses only.

    Recalculating every user who was given access by type would rewrite all their rows. With 30,000 NAS that
    is ~10,000 rows per such user, so one device change took minutes and rewrote millions of rows. Here only
    the rows for the changed addresses are added or removed; the result is the same."""
    from infrastructure.shared.db_locks import advisory_xact_lock
    nasnames = [n for n in dict.fromkeys(nasnames) if n]
    if not nasnames:
        return
    with advisory_xact_lock(0x52414453, using=DB):     # serialize grant/device syncs across concurrent edits
        names = selectors.usernames_with_type_grants()
        if not names:
            return
        grants = selectors.user_grants()
        roles = {n: r.lower() for n, r in NasRole.objects.filter(nasname__in=nasnames).values_list("nasname", "role")}
        present = set(Nas.objects.filter(nasname__in=nasnames).values_list("nasname", flat=True))
        should = set()
        for name in names:
            g = grants.get(name, {"types": [], "devices": []})
            types = {t.lower() for t in g["types"]}
            for ip in nasnames:
                # a device picked one by one stays; a device counts for a type while it exists as a single address
                by_type = ip in present and is_single_ip(ip) and roles.get(ip, "other") in types
                if ip in g["devices"] or by_type:
                    should.add((name, ip))
        have = set(UserDevice.objects.filter(username__in=names, nasname__in=nasnames).values_list("username", "nasname"))
        gone, new = have - should, should - have
        by_ip = {}
        for name, ip in gone:
            by_ip.setdefault(ip, []).append(name)
        for ip, users in by_ip.items():                  # one DELETE per changed address
            UserDevice.objects.filter(nasname=ip, username__in=users).delete()
        UserDevice.objects.bulk_create([UserDevice(username=n, nasname=ip) for n, ip in new],
                                       batch_size=2000, ignore_conflicts=True)
        # a user limited by type with no device of that type left keeps the "none" marker (and never "*")
        touched = {n for n, _ in gone | new}
        if touched:
            UserDevice.objects.filter(username__in=touched, nasname=ALL_DEVICES).delete()
            real = set(UserDevice.objects.filter(username__in=touched).exclude(nasname__in=(NO_DEVICE, ALL_DEVICES))
                       .values_list("username", flat=True).distinct())
            UserDevice.objects.filter(username__in=real, nasname=NO_DEVICE).delete()
            missing = touched - real - set(UserDevice.objects.filter(username__in=touched, nasname=NO_DEVICE)
                                            .values_list("username", flat=True))
            UserDevice.objects.bulk_create([UserDevice(username=n, nasname=NO_DEVICE) for n in missing],
                                           ignore_conflicts=True)


def ensure_all_device_markers(*, grant_legacy_all=False):
    """Backfill `ALL_DEVICES` ("*") in dbms_user_nas for existing unrestricted RADIUS users that have
    neither UserGrant nor UserDevice rows yet (needed before activating the fail-closed policy).
    Dry run unless explicitly authorized. Returns (missing_count, case_collisions) where case_collisions is a sorted list of
    lowercase usernames that appear with more than one casing in radcheck."""
    from infrastructure.shared.db_locks import advisory_xact_lock
    with advisory_xact_lock(0x52414453, using=DB):
        users = set(RadCheck.objects.filter(attribute__in=PASSWORD_ATTRS).values_list("username", flat=True))
        by_lower = {}
        for u in users:
            by_lower.setdefault(u.lower(), set()).add(u)
        collisions = sorted(k for k, vals in by_lower.items() if len(vals) > 1)
        with_grant = set(UserGrant.objects.values_list("username", flat=True))
        with_device = set(UserDevice.objects.values_list("username", flat=True))
        missing = sorted(users - with_grant - with_device)
        if missing and grant_legacy_all and not collisions:
            UserDevice.objects.bulk_create(
                [UserDevice(username=u, nasname=ALL_DEVICES) for u in missing],
                batch_size=2000,
                ignore_conflicts=True,
            )
        return len(missing), collisions





def create_user(username, password, level, devices=(), types=(), *, allow_all=False):
    from infrastructure.shared.db_locks import advisory_xact_lock
    with transaction.atomic(using=DB), advisory_xact_lock(0x52414453, using=DB):
        if selectors.user_exists(username):
            raise Conflict("That username already exists")
        _set_password(username, password)
        _set_access(username, list(devices), list(types), allow_all=allow_all)
        RadUserGroup.objects.filter(username=username).delete()
        RadUserGroup.objects.create(username=username, groupname=level, priority=1)


def update_user(username, level=None, password=None, devices=None, types=None, *, allow_all=False):
    """Omitted grants preserve existing access. Empty grants require an explicit access decision."""
    from infrastructure.shared.db_locks import advisory_xact_lock
    with transaction.atomic(using=DB), advisory_xact_lock(0x52414453, using=DB):
        if not selectors.user_exists(username):
            raise NotFound("User not found")
        if password:
            _set_password(username, password)
        if devices is not None or types is not None:
            _set_access(username, list(devices or []), list(types or []), allow_all=allow_all)
        if level:
            RadUserGroup.objects.filter(username=username).delete()
            RadUserGroup.objects.create(username=username, groupname=level, priority=1)


def set_user_active(username, active):
    """Deactivate (active=False) or activate a RADIUS user. A deactivated user keeps the password, level and
    devices; one radcheck row "Auth-Type := Reject" makes FreeRADIUS refuse every login of that user on every
    device, whatever the password (PAP and MS-CHAP alike). Activating removes that row again."""
    from infrastructure.shared.db_locks import advisory_xact_lock
    with transaction.atomic(using=DB), advisory_xact_lock(0x52414453, using=DB):
        if not selectors.user_exists(username):
            raise NotFound("User not found")
        RadCheck.objects.filter(username=username, **DISABLED_ROW).delete()
        if not active:
            RadCheck.objects.create(username=username, op=":=", **DISABLED_ROW)


def delete_user(username):
    from infrastructure.shared.db_locks import advisory_xact_lock
    with advisory_xact_lock(0x52414453, using=DB):
        RadCheck.objects.filter(username=username).delete()
        RadUserGroup.objects.filter(username=username).delete()
        UserDevice.objects.filter(username=username).delete()
        UserGrant.objects.filter(username=username).delete()


def generate_secret():
    return secrets.token_urlsafe(18)[:24]


def create_nas(nasname, shortname, vendor, secret, description=""):
    return Nas.objects.create(nasname=nasname, shortname=shortname, type=vendor,
                              secret=secret, description=description)


def _checked_role(role):
    return rules.checked_role(role, selectors.distinct_roles())


def set_nas_roles(nasnames, role):
    """Set the network role of these NAS clients (replacing any role they already had)."""
    NasRole.objects.filter(nasname__in=nasnames).delete()
    NasRole.objects.bulk_create([NasRole(nasname=n, role=role) for n in nasnames])


def update_nas_role(device, role):
    """Change a device's network role. Users given access by type gain or lose this device at once
    (resync_devices); nothing for FreeRADIUS to reload."""
    role = _checked_role(role)
    with transaction.atomic(using=DB):
        NasRole.objects.update_or_create(nasname=device.nasname, defaults={"role": role})
        resync_devices([device.nasname])
    return role


_RELOAD_CHECK = {"at": -1e9, "ok": True}


def reload_permission_ok():
    """True when the app may run RADIUS_RELOAD_CMD. For a sudo command this asks `sudo -n -l <command>`,
    which only checks the permission and does NOT restart anything. Cached for 5 minutes."""
    import time
    if time.monotonic() - _RELOAD_CHECK["at"] < 300:
        return _RELOAD_CHECK["ok"]
    try:
        cmd = shlex.split(settings.RADIUS_RELOAD_CMD)
    except ValueError:
        _RELOAD_CHECK.update(at=time.monotonic(), ok=False)
        return False
    ok = True
    if cmd and cmd[0] == "sudo":
        rest = [c for c in cmd[1:] if c not in ("-n", "--non-interactive")]
        try:
            ok = subprocess.run(["sudo", "-n", "-l", *rest], capture_output=True, timeout=10).returncode == 0
        except Exception:
            ok = False
    _RELOAD_CHECK.update(at=time.monotonic(), ok=ok)
    return ok


def reload_radius():
    """FreeRADIUS reads the nas table only at start, so it is restarted after a device change."""
    try:
        r = subprocess.run(shlex.split(settings.RADIUS_RELOAD_CMD), capture_output=True, timeout=30)
        return r.returncode == 0
    except Exception:
        return False


def sync_firewall():
    """Keep UDP 1812/1813 open in ufw for exactly the devices on NAS Clients (RADIUS_FIREWALL_CMD, set by
    deploy/radius/enable_firewall_sync.sh; empty = off). The root script reads the addresses from the database
    itself and takes no arguments. It runs in the background so saving a device never waits for ufw, and
    coalesces burst NAS changes into at most one trailing re-run.
    Returns True when a sync was started."""
    cmd = (getattr(settings, "RADIUS_FIREWALL_CMD", "") or "").strip()
    if not cmd:
        return False

    global _FIREWALL_RUNNING, _FIREWALL_DIRTY
    with _FIREWALL_LOCK:
        if _FIREWALL_RUNNING:
            _FIREWALL_DIRTY = True
            return True
        _FIREWALL_RUNNING = True
        _FIREWALL_DIRTY = False

    def run():
        global _FIREWALL_RUNNING, _FIREWALL_DIRTY
        while True:
            try:
                r = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=180)
                if r.returncode:
                    logger.warning("RADIUS firewall sync failed (%s): %s", r.returncode, (r.stderr or r.stdout)[-300:])
            except Exception as exc:
                logger.warning("RADIUS firewall sync could not run: %s", exc)
            with _FIREWALL_LOCK:
                if _FIREWALL_DIRTY:
                    _FIREWALL_DIRTY = False
                    continue
                _FIREWALL_RUNNING = False
                return

    threading.Thread(target=run, name="radius-firewall-sync", daemon=True).start()
    return True


_FIREWALL_LOCK = threading.Lock()
_FIREWALL_RUNNING = False
_FIREWALL_DIRTY = False



def name_nas_from_syslog(ip, hostname):
    """Compatibility entry point for one source; see name_nas_batch_from_syslog."""
    return bool(name_nas_batch_from_syslog([(ip, hostname)]))


def name_nas_batch_from_syslog(names):
    """Set empty or address-only NAS labels from device names, without overwriting
    manual names. UPDATE ... RETURNING identifies exactly the changed labels, even
    if multiple receivers or an administrator edit the same device concurrently.
    The audit trail is best-effort, as for the existing single-source mutation.
    """
    import re
    candidates = {}
    for ip, hostname in names:
        hostname = re.sub(r"[^A-Za-z0-9._-]", "", (hostname or "").strip())[:32]
        if ip and hostname and hostname != ip:
            candidates[ip] = hostname
    if not candidates:
        return 0
    rows = sorted(candidates.items())
    table = connections[DB].ops.quote_name(Nas._meta.db_table)
    changed = set()
    batch_size = 500
    with transaction.atomic(using=DB), connections[DB].cursor() as cursor:
        for start in range(0, len(rows), batch_size):
            batch = rows[start:start + batch_size]
            values = ", ".join(["(%s, %s)"] * len(batch))
            cursor.execute(
                f"UPDATE {table} AS nas SET shortname = incoming.hostname "
                + f"FROM (VALUES {values}) AS incoming(ip, hostname) "
                + "WHERE nas.nasname = incoming.ip AND (nas.shortname = '' OR nas.shortname = nas.nasname) "
                + "RETURNING nas.nasname, nas.shortname",
                [value for row in batch for value in row],
            )
            changed.update(cursor.fetchall())
    if changed:
        try:
            AuditLog.objects.using(DB).bulk_create(
                [AuditLog(actor="system", action="nas.name", target=ip[:200],
                          detail=f"name {name} taken from the device's syslog")
                 for ip, name in sorted(changed)], batch_size=batch_size)
        except Exception as exc:
            logger.error("RADIUS audit unavailable for nas.name (%s)", type(exc).__name__)
        logger.info("NAS Clients: %s unnamed device labels updated from syslog", len(changed))
    return len(changed)


def update_nas_type(device, vendor):
    """Change a device's (NasClient) type; FreeRADIUS reads nas.type on every login, so no restart is needed."""
    Nas.objects.filter(pk=device.id).update(type=vendor)


def delete_nas(device):
    """Remove a device (NasClient) and restart FreeRADIUS so its access stops at once. Returns True when the restart worked."""
    from infrastructure.shared.db_locks import advisory_xact_lock
    nasname = device.nasname
    with transaction.atomic(using=DB), advisory_xact_lock(0x52414453, using=DB):
        Nas.objects.filter(pk=device.id).delete()
        NasRole.objects.filter(nasname=nasname).delete()
        direct_users = set(
            UserGrant.objects.filter(kind=UserGrant.DEVICE, value=nasname).values_list("username", flat=True)
        )
        # Include accounts with older per-NAS rows and type-only access, too.
        affected = direct_users | set(UserDevice.objects.filter(nasname=nasname).values_list("username", flat=True))
        if direct_users:
            UserGrant.objects.filter(kind=UserGrant.DEVICE, value=nasname).delete()
        UserDevice.objects.filter(nasname=nasname).delete()
        resync_devices([nasname])
        if affected:
            remaining = set(
                UserDevice.objects.filter(username__in=affected).values_list("username", flat=True)
            )
            missing = affected - remaining
            if missing:
                UserDevice.objects.bulk_create(
                    [UserDevice(username=u, nasname=NO_DEVICE) for u in missing],
                    ignore_conflicts=True,
                )
    sync_firewall()                     # close RADIUS in the firewall for this address
    return reload_radius()

# ---------- add one or many NAS clients at once ----------
split_list = rules.split_list


def add_nas_devices(addresses_text, names_text, vendor, secret="", description="", role=""):
    """Add one or several NAS clients. Addresses and names are comma-separated lists in the same order;
    with no names the addresses are used as names. Every entry is checked first: one invalid address or name
    saves nothing. Addresses already in NAS Clients (or listed twice) are skipped, not changed.
    All devices of one batch share one secret, vendor and network role (free text; empty = "Other").
    FreeRADIUS is restarted at most once, when dynamic lookup cannot handle the new entry.
    Returns {"added": [...], "skipped": [...], "secret", "reloaded", "restarted"}."""
    entries = rules.nas_batch(addresses_text, names_text, vendor, secret, description)
    role = _checked_role(role)

    added, skipped, seen = [], [], set()
    from infrastructure.shared.db_locks import advisory_xact_lock
    batch_secret = secret or generate_secret()
    with transaction.atomic(using=DB), advisory_xact_lock(0x52414453, using=DB):
        for addr, name in entries:
            if addr in seen:
                skipped.append({"nasname": addr, "name": name, "reason": "listed twice"})
                continue
            seen.add(addr)
            if selectors.nas_exists(addr):
                skipped.append({"nasname": addr, "name": name, "reason": "already in NAS (left unchanged)"})
                continue
            device = create_nas(addr, name, vendor, batch_secret, description)
            added.append({"id": device.pk, "name": name, "nasname": addr})
        if added:
            set_nas_roles([d["nasname"] for d in added], role)
            resync_devices([d["nasname"] for d in added])   # users allowed on this type can use them at once

    dynamic = getattr(settings, "RADIUS_DYNAMIC_CLIENTS", False)
    # The installed dynamic catch-all covers only IPv4. IPv6 NAS entries and
    # networks must be loaded from the static SQL client list at startup.
    needs_restart = bool(added) and (not dynamic or any(
        not is_single_ip(d["nasname"]) or ipaddress.ip_address(d["nasname"]).version != 4
        for d in added
    ))
    reloaded = reload_radius() if needs_restart else True
    if added:
        sync_firewall()                 # open RADIUS in the firewall for the new addresses
    return {"added": added, "skipped": skipped, "secret": batch_secret if added else "",
            "reloaded": reloaded, "restarted": needs_restart}
