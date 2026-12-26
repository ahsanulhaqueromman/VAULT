"""Offline SSH host identity approval. No DNS, socket, authentication or device commands."""
import base64
import binascii
import hashlib
import ipaddress
import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_public_key


class TrustError(ValueError):
    """Safe operator-facing message. Never include supplied public key text or decoder exceptions."""


@dataclass(frozen=True)
class Identity:
    algorithm: str
    encoded: str
    fingerprint: str


def endpoint(device, address, port, inventory_host=None):
    """Match netguard's canonical IP without resolving a hostname or changing destination policy."""
    if port != int(device.port or 22) or not 1 <= port <= 65535:
        raise TrustError("SSH port differs from the inventory. Refresh the device record.")
    try:
        ip = ipaddress.ip_address(address)
        if "%" in address:
            raise ValueError
    except ValueError:
        raise TrustError("Supply the literal management IP, without a scope or port.") from None
    try:
        saved = ipaddress.ip_address(device.ip)
    except ValueError:
        if inventory_host != device.ip:
            raise TrustError("For a hostname, also confirm the exact inventory name with --inventory-host.")
    else:
        if (getattr(saved, "ipv4_mapped", None) or saved) != (getattr(ip, "ipv4_mapped", None) or ip):
            raise TrustError("Address differs from the selected device.")
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def host_label(ip, port):
    return ip if port == 22 else f"[{ip}]:{port}"


def _read(path, limit=16384):
    """None means absent. Never treat permissions errors, links or empty files as new endpoints."""
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise TrustError("Cannot inspect SSH trust file. Check access and restore trusted records.") from None
    if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
        raise TrustError("Unsafe or oversized SSH trust file. Check permissions and restore trusted records.")
    try:
        with path.open("rb") as stream:
            return stream.read(limit + 1).decode("utf-8")
    except (UnicodeError, OSError):
        raise TrustError("Cannot read SSH trust file. Restore verified data before retrying.") from None


def parse_public(text):
    """Accept one canonical, supported OpenSSH public key with an optional comment."""
    if not text or len(text.strip().splitlines()) != 1:
        raise TrustError("Provide exactly one OpenSSH public host key.")
    fields = text.split()
    if len(fields) < 2:
        raise TrustError("Expected an OpenSSH public key type and base64 data.")
    algorithm, encoded = fields[:2]
    try:
        raw = base64.b64decode(encoded, validate=True)
        entry = f"{algorithm} {encoded}".encode("ascii")
        key = load_ssh_public_key(entry)
        if key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH) != entry:
            raise ValueError
    except (ValueError, TypeError, UnsupportedAlgorithm, binascii.Error, UnicodeError):
        raise TrustError("Invalid or unsupported SSH public key. No change was made.") from None
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
    return Identity(algorithm, encoded, "SHA256:" + digest)


def current_identity(target, label):
    text = _read(target)
    if text is None:
        return None
    rows = [line.split() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if len(rows) != 1 or len(rows[0]) != 3 or rows[0][0] != label:
        raise TrustError("Expected one host key for this exact endpoint. Preserve the file for manual review.")
    return parse_public(" ".join(rows[0][1:]))


def manifest_path(folder, device_id):
    return folder / f"device-{int(device_id)}.trust.json"


def approvals(path):
    raw = _read(path, 1024 * 1024)
    if raw is None:
        return {}
    try:
        entries = json.loads(raw)
        if not isinstance(entries, dict) or not entries or not all(
            re.fullmatch(r"device-[0-9a-f]{64}\.known_hosts", k)
            and isinstance(v, str) and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", v)
            for k, v in entries.items()
        ):
            raise ValueError
        return entries
    except (ValueError, RecursionError):
        raise TrustError("Invalid SSH approval record. Restore trusted records before retrying.") from None


def seen_path(target):
    return target.with_name(target.name + ".seen")


def mark_seen(target, write):
    """Keep an independent record of prior contact if the known_hosts file later disappears."""
    marker = seen_path(target)
    if _read(marker) is None:
        write(marker, "Pinned endpoint. Do not automatically re-enroll.\n")


def has_trust_state(target, device_id):
    """Disabled checking is only a legacy option where no prior trust record exists."""
    try:
        if approvals(manifest_path(target.parent, device_id)):
            return True
        return any(path.name == target.name or path.name == seen_path(target).name
                   or path.name.startswith(target.name + ".corrupt-") for path in target.parent.iterdir())
    except FileNotFoundError:
        return False
    except OSError:
        raise TrustError("Cannot check for existing SSH pins. Check storage and permissions.") from None


def verify_policy(target, device_id, label, policy, legacy_pin):
    """Inspect approved pins without automatic repair. Caller holds both locks through login."""
    if policy not in ("compat", "verified"):
        raise TrustError("Invalid SSH enrollment policy. Use compat or verified.")
    entries = approvals(manifest_path(target.parent, device_id))
    expected = entries.get(target.name)
    if expected:
        current = current_identity(target, label)
        if not current or current.fingerprint != expected:
            raise TrustError("Approved SSH host key missing or different. Inspect with ssh_host_key show. "
                             "Restore the approved pin or verify a planned rotation independently.")
        return True
    if policy == "compat":
        if legacy_pin(target):
            return True
        if not entries and _read(seen_path(target)) is None:
            return False
    raise TrustError("SSH enrollment required before login. Verify the fingerprint independently and "
                     "use the ssh_host_key enroll command on the VAULT server.")


def apply_approval(device, ip, action, target, public_file, fingerprint, current, ticket, audit, write):
    """Caller holds both locks. Publish approval first so an interrupted change cannot admit another key."""
    manifest = manifest_path(target.parent, device.id)
    entries = approvals(manifest)
    label = host_label(ip, int(device.port or 22))
    saved = current_identity(target, label)
    approved = entries.get(target.name)
    old = saved.fingerprint if saved else None
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}", ticket or ""):
        raise TrustError("Supply a short change reference with --ticket.")
    candidate = parse_public(_read(Path(public_file)))
    if candidate.algorithm not in ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                                   "ecdsa-sha2-nistp521"):
        raise TrustError("Unsupported SSH key type. Keep the current pin and review device support.")
    if not fingerprint or candidate.fingerprint != fingerprint:
        raise TrustError("The supplied key does not match the independent SHA256 fingerprint.")
    if action == "enroll":
        if current or (old and old != fingerprint) or (approved and approved != fingerprint):
            raise TrustError("Enrollment cannot change an existing identity. Verify the old fingerprint and use rotate.")
    elif action == "rotate":
        if not old or current != old or fingerprint == old or (approved and approved != old):
            raise TrustError("Rotation requires the exact current fingerprint and a different verified replacement.")
    elif action == "restore":
        if not approved or fingerprint != approved or current != old:
            raise TrustError("Restore requires the approved key and the exact current fingerprint if present.")
    else:
        raise TrustError("Unknown approval operation.")
    detail = (f"device={device.id} endpoint={label} ticket={ticket} operation={action} "
              f"algorithm={candidate.algorithm} old={old or 'none'} new={candidate.fingerprint}")
    audit("ssh.hostkey.approved", detail)
    entries[target.name] = candidate.fingerprint
    try:
        mark_seen(target, write)
        write(manifest, json.dumps(entries, sort_keys=True) + "\n")
        write(target, f"{label} {candidate.algorithm} {candidate.encoded}\n")
    except (OSError, TrustError):
        audit("ssh.hostkey.write_failed", detail)
        raise TrustError("SSH trust update interrupted. Inspect both records with show before retrying.") from None
    audit("ssh.hostkey.installed", detail)
    return candidate
