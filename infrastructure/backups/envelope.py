"""Versioned authenticated encryption for saved configuration snapshots.

Derive a dedicated snapshot key from each existing VAULT recovery key. Existing
secret.key and secret.key.old recovery archives therefore remain sufficient.
Legacy snapshots without the version marker remain readable.
"""
import base64
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings

from core.keys import load_or_create_key


PREFIX = b"VAULT-SNAPSHOT-ENC-"
MAGIC = PREFIX + b"1\n"
_CONTEXT = b"BdREN VAULT configuration snapshot v1"

_INDEX_MAGIC=b"VAULT-IP-CANDIDATES-ENC-1\n"
_INDEX_CONTEXT=b"BdREN VAULT IP candidate index encryption v1"


class BackupEnvelopeError(ValueError):
    """A snapshot or recovery key could not be authenticated."""


@lru_cache(maxsize=8)
def _cipher(path, stamp, old_stamp, context=_CONTEXT):
    """Derive a separate encryption domain while preserving existing key rotation."""
    old = path.with_name(path.name + ".old")
    primary = [line for line in path.read_bytes().splitlines() if line.strip()]
    if not primary:
        raise BackupEnvelopeError("Missing primary snapshot recovery key")
    old_lines = old.read_bytes().splitlines() if old_stamp is not None else []
    keys = []
    for master in primary + old_lines:
        if not master.strip():
            continue
        material = base64.urlsafe_b64decode(master.strip())
        if len(material) != 32:
            raise BackupEnvelopeError("Invalid snapshot recovery key")
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(material)
        keys.append(Fernet(base64.urlsafe_b64encode(derived)))
    if not keys:
        raise BackupEnvelopeError("Missing snapshot recovery key")
    return MultiFernet(keys)


def _snapshot_cipher(create=False, context=_CONTEXT):
    path = Path(settings.FERNET_KEY_FILE)
    old = path.with_name(path.name + ".old")
    if path.is_symlink():
        raise BackupEnvelopeError("Invalid snapshot recovery key")
    if not path.is_file():
        if not create:
            # A read must never silently create a new key when the old one is lost.
            raise BackupEnvelopeError("Missing snapshot recovery key")
        load_or_create_key(path, Fernet.generate_key)
    def generation(file):
        info=file.stat()
        return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    return _cipher(path, generation(path),
                   generation(old) if old.is_file() and not old.is_symlink() else None, context)


def seal(data):
    """Encrypt an entire configuration before writing any bytes to disk."""
    try:
        return MAGIC + _snapshot_cipher(create=True).encrypt(data)
    except (ValueError, OSError, TypeError) as exc:
        raise BackupEnvelopeError("Could not encrypt configuration snapshot") from exc


def open_snapshot(data):
    """Authenticated decryption of v1 snapshots; legacy plain text remains readable."""
    if not data.startswith(PREFIX):
        return data
    if not data.startswith(MAGIC):
        raise BackupEnvelopeError("Unsupported encrypted configuration format")
    try:
        return _snapshot_cipher().decrypt(data[len(MAGIC):])
    except (InvalidToken, ValueError, OSError, TypeError) as exc:
        raise BackupEnvelopeError("Could not authenticate encrypted configuration snapshot") from exc


def seal_ip_index(data):
    """Derivative metadata has a separate key and cannot create recovery keys."""
    try:
        return _INDEX_MAGIC+_snapshot_cipher(context=_INDEX_CONTEXT).encrypt(data)
    except (ValueError,OSError,TypeError) as exc:
        raise BackupEnvelopeError("Could not encrypt IP evidence index") from exc


def open_ip_index(data):
    if not data.startswith(_INDEX_MAGIC):
        raise BackupEnvelopeError("Invalid IP evidence index format")
    try:
        return _snapshot_cipher(context=_INDEX_CONTEXT).decrypt(data[len(_INDEX_MAGIC):])
    except (InvalidToken,ValueError,OSError,TypeError) as exc:
        raise BackupEnvelopeError("Could not authenticate IP evidence index") from exc

_SUGGEST_MAGIC=b"VAULT-IP-SUGGESTIONS-ENC-1\n"
_SUGGEST_CONTEXT=b"BdREN VAULT masked IP suggestions encryption v1"


def seal_ip_suggestions(data):
    return _SUGGEST_MAGIC+_snapshot_cipher(context=_SUGGEST_CONTEXT).encrypt(data)


def open_ip_suggestions(data):
    if not data.startswith(_SUGGEST_MAGIC):
        raise BackupEnvelopeError("Invalid IP suggestions format")
    try:
        return _snapshot_cipher(context=_SUGGEST_CONTEXT).decrypt(data[len(_SUGGEST_MAGIC):])
    except (InvalidToken,ValueError,OSError,TypeError) as exc:
        raise BackupEnvelopeError("Could not authenticate IP suggestions") from exc

_EVENT_MAGIC=b"VAULT-IP-SUGGESTION-EVENT-1\n"
_EVENT_CONTEXT=b"BdREN VAULT IP suggestion maintenance event v1"


def seal_ip_suggestion_event(data):
    return _EVENT_MAGIC+_snapshot_cipher(context=_EVENT_CONTEXT).encrypt(data)


def open_ip_suggestion_event(data):
    if not data.startswith(_EVENT_MAGIC):
        raise BackupEnvelopeError("Invalid suggestion event")
    try:
        return _snapshot_cipher(context=_EVENT_CONTEXT).decrypt(data[len(_EVENT_MAGIC):])
    except (InvalidToken,ValueError,OSError,TypeError) as exc:
        raise BackupEnvelopeError("Could not authenticate suggestion event") from exc

_DUPLICATE_MAGIC=b"VAULT-IP-DUPLICATE-AUDIT-ENC-1\n"
_DUPLICATE_CONTEXT=b"BdREN VAULT duplicate audit evidence encryption v1"
_DUPLICATE_HMAC_CONTEXT=b"BdREN VAULT duplicate audit blind key v1"


def seal_duplicate_audit(data):
    return _DUPLICATE_MAGIC+_snapshot_cipher(context=_DUPLICATE_CONTEXT).encrypt(data)


def open_duplicate_audit(data):
    if not data.startswith(_DUPLICATE_MAGIC):
        raise BackupEnvelopeError("Invalid duplicate audit record")
    try:
        return _snapshot_cipher(context=_DUPLICATE_CONTEXT).decrypt(data[len(_DUPLICATE_MAGIC):])
    except (InvalidToken, ValueError, OSError, TypeError) as exc:
        raise BackupEnvelopeError("Could not authenticate duplicate audit record") from exc


def duplicate_audit_key():
    """Opaque equality keys are separate from the encrypted evidence domain."""
    file=Path(settings.FERNET_KEY_FILE)
    if file.is_symlink() or not file.is_file():
        raise BackupEnvelopeError("Missing duplicate audit recovery key")
    try:
        master=next(line for line in file.read_bytes().splitlines() if line.strip())
        material=base64.urlsafe_b64decode(master.strip())
        if len(material)!=32:raise ValueError("Invalid key")
        return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=_DUPLICATE_HMAC_CONTEXT).derive(material)
    except (OSError,ValueError,StopIteration) as exc:
        raise BackupEnvelopeError("Invalid duplicate audit recovery key") from exc
