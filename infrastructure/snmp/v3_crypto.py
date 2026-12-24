"""SNMPv3 USM privacy ciphers: AES-128/192/256 CFB-128 (RFC 3826) and CBC-DES (RFC 3414).

Uses `cryptography` AES block primitive for CFB-128 (avoiding deprecated CFB mode wrappers in cryptography 49+)
and a self-contained FIPS 46-3 DES-CBC cipher so single DES works reliably on OpenSSL 3.x hosts.
"""
import itertools
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from domain.snmp.codec import SnmpCodecError

_SALT_COUNTER = itertools.count(secrets.randbits(31))

# ---------- FIPS 46-3 56-bit DES tables (for RFC 3414 CBC-DES compatibility on OpenSSL 3.x) ----------
_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_FP = (
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
)
_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_SBOX = (
    (
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ),
    (
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ),
    (
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ),
    (
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ),
    (
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ),
    (
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ),
    (
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ),
    (
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ),
)


def _permute(val: int, width: int, table: tuple) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((val >> (width - pos)) & 1)
    return out


def _des_subkeys(key8: bytes) -> list:
    k64 = int.from_bytes(key8, "big")
    k56 = _permute(k64, 64, _PC1)
    c = (k56 >> 28) & 0x0FFFFFFF
    d = k56 & 0x0FFFFFFF
    subkeys = []
    for sh in _SHIFTS:
        c = ((c << sh) | (c >> (28 - sh))) & 0x0FFFFFFF
        d = ((d << sh) | (d >> (28 - sh))) & 0x0FFFFFFF
        subkeys.append(_permute((c << 28) | d, 56, _PC2))
    return subkeys


def _des_block(block_int: int, subkeys: list) -> int:
    perm = _permute(block_int, 64, _IP)
    left = (perm >> 32) & 0xFFFFFFFF
    right = perm & 0xFFFFFFFF
    for sk in subkeys:
        exp = _permute(right, 32, _E) ^ sk
        s_out = 0
        for box_idx in range(8):
            chunk = (exp >> (42 - 6 * box_idx)) & 0x3F
            row = ((chunk & 0x20) >> 4) | (chunk & 0x01)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _SBOX[box_idx][(row << 4) | col]
        f_val = _permute(s_out, 32, _P)
        left, right = right, left ^ f_val
    return _permute((right << 32) | left, 64, _FP)


def des_cbc_encrypt(key8: bytes, iv8: bytes, data: bytes) -> bytes:
    if len(key8) != 8 or len(iv8) != 8:
        raise SnmpCodecError("DES requires an 8-byte key and 8-byte IV")
    rem = len(data) % 8
    padded = data + (b"\x00" * (8 - rem)) if rem else data
    if not padded:
        padded = b"\x00" * 8
    subkeys = _des_subkeys(key8)
    prev = int.from_bytes(iv8, "big")
    out = bytearray()
    for i in range(0, len(padded), 8):
        blk = int.from_bytes(padded[i:i + 8], "big") ^ prev
        prev = _des_block(blk, subkeys)
        out.extend(prev.to_bytes(8, "big"))
    return bytes(out)


def des_cbc_decrypt(key8: bytes, iv8: bytes, data: bytes) -> bytes:
    if len(key8) != 8 or len(iv8) != 8:
        raise SnmpCodecError("DES requires an 8-byte key and 8-byte IV")
    if not data or (len(data) % 8) != 0:
        raise SnmpCodecError("Encrypted DES ScopedPDU length must be a non-zero multiple of 8 bytes")
    rev_subkeys = list(reversed(_des_subkeys(key8)))
    prev = int.from_bytes(iv8, "big")
    out = bytearray()
    for i in range(0, len(data), 8):
        ct = int.from_bytes(data[i:i + 8], "big")
        pt = _des_block(ct, rev_subkeys) ^ prev
        out.extend(pt.to_bytes(8, "big"))
        prev = ct
    return bytes(out)


def aes_cfb128_encrypt(key: bytes, iv16: bytes, data: bytes) -> bytes:
    if len(key) not in (16, 24, 32) or len(iv16) != 16:
        raise SnmpCodecError("AES-CFB-128 requires a 16/24/32-byte key and 16-byte IV")
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = bytearray()
    prev = iv16
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        ks = ecb.update(prev)
        ct = bytes(a ^ b for a, b in zip(blk, ks))
        out.extend(ct)
        prev = ct
    ecb.finalize()
    return bytes(out)


def aes_cfb128_decrypt(key: bytes, iv16: bytes, data: bytes) -> bytes:
    if len(key) not in (16, 24, 32) or len(iv16) != 16:
        raise SnmpCodecError("AES-CFB-128 requires a 16/24/32-byte key and 16-byte IV")
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = bytearray()
    prev = iv16
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        ks = ecb.update(prev)
        pt = bytes(a ^ b for a, b in zip(blk, ks))
        out.extend(pt)
        prev = blk
    ecb.finalize()
    return bytes(out)


def _norm_priv_proto(priv_protocol: str) -> str:
    p = (priv_protocol or "AES").strip().upper()
    return "AES" if p in ("AES-128", "AES128") else p


def encrypt_scoped_pdu(
    scoped_pdu: bytes,
    *,
    priv_protocol: str,
    priv_key: bytes,
    engine_boots: int,
    engine_time: int,
    salt: bytes = None,
) -> tuple:
    """Encrypt SNMPv3 ScopedPDU -> (ciphertext, msgPrivacyParameters)."""
    proto = _norm_priv_proto(priv_protocol)
    boots_b = (max(0, int(engine_boots)) & 0xFFFFFFFF).to_bytes(4, "big")
    time_b = (max(0, int(engine_time)) & 0xFFFFFFFF).to_bytes(4, "big")

    if proto == "DES":
        if len(priv_key) < 16:
            raise SnmpCodecError("DES privacy key must be 16 bytes")
        des_key = priv_key[:8]
        pre_iv = priv_key[8:16]
        if salt is None:
            local_cnt = next(_SALT_COUNTER) & 0xFFFFFFFF
            priv_params = boots_b + local_cnt.to_bytes(4, "big")
        else:
            if len(salt) != 8:
                raise SnmpCodecError("DES privacy salt must be 8 bytes")
            priv_params = bytes(salt)
        iv = bytes(a ^ b for a, b in zip(pre_iv, priv_params))
        return des_cbc_encrypt(des_key, iv, scoped_pdu), priv_params

    key_len = {"AES": 16, "AES-192": 24, "AES-256": 32}.get(proto)
    if key_len is None:
        raise SnmpCodecError(f"Unsupported SNMPv3 privacy protocol: {priv_protocol}")
    if len(priv_key) < key_len:
        raise SnmpCodecError(f"{proto} privacy key must be at least {key_len} bytes")
    if salt is None:
        priv_params = (next(_SALT_COUNTER) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
    else:
        if len(salt) != 8:
            raise SnmpCodecError("AES privacy salt must be 8 bytes")
        priv_params = bytes(salt)
    iv = boots_b + time_b + priv_params
    return aes_cfb128_encrypt(priv_key[:key_len], iv, scoped_pdu), priv_params


def decrypt_scoped_pdu(
    ciphertext: bytes,
    priv_params: bytes,
    *,
    priv_protocol: str,
    priv_key: bytes,
    engine_boots: int,
    engine_time: int,
) -> bytes:
    """Decrypt SNMPv3 encryptedPDU OCTET STRING -> plaintext ScopedPDU bytes."""
    proto = _norm_priv_proto(priv_protocol)
    if len(priv_params) != 8:
        raise SnmpCodecError("SNMPv3 privacy parameters (salt) must be 8 bytes")
    if proto == "DES":
        if len(priv_key) < 16:
            raise SnmpCodecError("DES privacy key must be 16 bytes")
        des_key = priv_key[:8]
        pre_iv = priv_key[8:16]
        iv = bytes(a ^ b for a, b in zip(pre_iv, priv_params))
        return des_cbc_decrypt(des_key, iv, ciphertext)

    key_len = {"AES": 16, "AES-192": 24, "AES-256": 32}.get(proto)
    if key_len is None:
        raise SnmpCodecError(f"Unsupported SNMPv3 privacy protocol: {priv_protocol}")
    if len(priv_key) < key_len:
        raise SnmpCodecError(f"{proto} privacy key must be at least {key_len} bytes")
    boots_b = (max(0, int(engine_boots)) & 0xFFFFFFFF).to_bytes(4, "big")
    time_b = (max(0, int(engine_time)) & 0xFFFFFFFF).to_bytes(4, "big")
    iv = boots_b + time_b + priv_params
    return aes_cfb128_decrypt(priv_key[:key_len], iv, ciphertext)
