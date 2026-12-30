"""Versioned authenticated encryption for saved configuration snapshots.

Derive a dedicated snapshot key from each existing VAULT recovery key. Existing
secret.key and secret.key.old recovery archives therefore remain sufficient.
Legacy snapshots without the version marker remain readable.
"""
import base64
import gzip
import zlib
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings

from core.keys import load_or_create_key


PREFIX = b"VAULT-SNAPSHOT-ENC-"
MAGIC = PREFIX + b"1\n"
COMPRESSED_MAGIC = PREFIX + b"2\n"
MAX_COMPRESSED_PLAINTEXT = 64 * 1024 * 1024
_CONTEXT = b"BdREN VAULT configuration snapshot v1"
_COMPRESSED_CONTEXT = b"BdREN VAULT configuration snapshot v2 gzip"


class BackupEnvelopeError(ValueError):
    """A snapshot or recovery key could not be authenticated."""


@lru_cache(maxsize=8)
def _cipher(path, stamp, old_stamp, context):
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
    """Compress useful-size configs before authenticated encryption, never on disk."""
    try:
        if (settings.BACKUP_COMPRESSION and
                1024 <= len(data) <= MAX_COMPRESSED_PLAINTEXT):
            packed = gzip.compress(data, compresslevel=6, mtime=0)
            # Avoid overhead for already compact or incompressible material.
            if len(packed) + 32 < len(data):
                return COMPRESSED_MAGIC + _snapshot_cipher(
                    create=True, context=_COMPRESSED_CONTEXT).encrypt(packed)
        return MAGIC + _snapshot_cipher(create=True).encrypt(data)
    except (ValueError, OSError, TypeError, zlib.error) as exc:
        raise BackupEnvelopeError("Could not encrypt configuration snapshot") from exc


def _unpack(packed):
    """Bound output, require a single complete GZIP stream and reject trailing data."""
    decoder = zlib.decompressobj(wbits=31)
    plain = decoder.decompress(packed, MAX_COMPRESSED_PLAINTEXT + 1)
    if (len(plain) > MAX_COMPRESSED_PLAINTEXT or not decoder.eof or
            decoder.unconsumed_tail or decoder.unused_data):
        raise BackupEnvelopeError("Invalid or oversized compressed configuration")
    return plain


def open_snapshot(data):
    """Authenticate and read v1, compressed v2, or legacy plaintext snapshots."""
    try:
        if data.startswith(b"\x1f\x8b"):
            return _unpack(data)
        if not data.startswith(PREFIX):
            return data
        if data.startswith(COMPRESSED_MAGIC):
            packed = _snapshot_cipher(context=_COMPRESSED_CONTEXT).decrypt(data[len(COMPRESSED_MAGIC):])
            return _unpack(packed)
        if data.startswith(MAGIC):
            return _snapshot_cipher().decrypt(data[len(MAGIC):])
        raise BackupEnvelopeError("Unsupported encrypted configuration format")
    except (InvalidToken, ValueError, OSError, TypeError, zlib.error) as exc:
        raise BackupEnvelopeError("Could not authenticate or decode encrypted configuration snapshot") from exc
