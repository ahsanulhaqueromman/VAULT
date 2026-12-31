"""Pure-Python ASN.1/BER codec for read-only SNMPv2c (RFC 3416) and SNMPv3 USM (RFC 3412 / 3414 / 3826 / 7860).

Supports GetRequest (0xA0), GetNextRequest (0xA1), GetResponse (0xA2), GetBulkRequest (0xA5) and Report (0xA8).
Never builds SetRequest packets.
"""
import hashlib
import hmac
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

SNMP_V2C = 1
SNMP_V3 = 3

USM_SECURITY_MODEL = 3
MSG_FLAG_AUTH = 0x01
MSG_FLAG_PRIV = 0x02
MSG_FLAG_REPORTABLE = 0x04

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30

TAG_IP_ADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46

TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

TAG_GET_REQUEST = 0xA0
TAG_GETNEXT_REQUEST = 0xA1
TAG_GET_RESPONSE = 0xA2
TAG_GETBULK_REQUEST = 0xA5
TAG_REPORT = 0xA8

OID_USM_UNSUPPORTED_SEC_LEVELS = "1.3.6.1.6.3.15.1.1.1.0"
OID_USM_NOT_IN_TIME_WINDOWS = "1.3.6.1.6.3.15.1.1.2.0"
OID_USM_UNKNOWN_USER_NAMES = "1.3.6.1.6.3.15.1.1.3.0"
OID_USM_UNKNOWN_ENGINE_IDS = "1.3.6.1.6.3.15.1.1.4.0"
OID_USM_WRONG_DIGESTS = "1.3.6.1.6.3.15.1.1.5.0"
OID_USM_DECRYPTION_ERRORS = "1.3.6.1.6.3.15.1.1.6.0"

USM_REPORT_MESSAGES = {
    OID_USM_UNSUPPORTED_SEC_LEVELS: "SNMPv3 rejected by device: unsupported security level",
    OID_USM_NOT_IN_TIME_WINDOWS: "SNMPv3 time window synchronization failed",
    OID_USM_UNKNOWN_USER_NAMES: "SNMPv3 authentication failed: unknown USM username",
    OID_USM_UNKNOWN_ENGINE_IDS: "SNMPv3 engine discovery failed: unknown engine ID",
    OID_USM_WRONG_DIGESTS: "SNMPv3 authentication failed: wrong auth password or protocol",
    OID_USM_DECRYPTION_ERRORS: "SNMPv3 decryption failed: wrong privacy password or protocol",
}

# (hash_constructor, truncated_mac_bytes) per RFC 3414 & RFC 7860
_AUTH_SPECS = {
    "MD5": (hashlib.md5, 12),
    "SHA": (hashlib.sha1, 12),
    "SHA-224": (hashlib.sha224, 16),
    "SHA-256": (hashlib.sha256, 24),
    "SHA-384": (hashlib.sha384, 32),
    "SHA-512": (hashlib.sha512, 48),
}
_PRIV_KEY_BYTES = {
    "DES": 16,
    "AES": 16,
    "AES-192": 24,
    "AES-256": 32,
}

_KEY_CACHE_LOCK = threading.Lock()
_KEY_CACHE = {}
_KEY_CACHE_MAX = 256

ERROR_NAMES = {
    0: "noError",
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "resourceUnavailable",
    14: "commitFailed",
    15: "undoFailed",
    16: "authorizationError",
    17: "notWritable",
    18: "inconsistentName",
}


class SnmpCodecError(ValueError):
    """Raised when an SNMPv2c/v3 packet or OID cannot be encoded or decoded."""


class SnmpAuthError(SnmpCodecError):
    """Raised when an SNMPv3 response fails USM HMAC integrity verification."""


class SnmpPrivError(SnmpCodecError):
    """Raised when an SNMPv3 encrypted ScopedPDU cannot be decrypted."""


class _Sentinel:
    def __init__(self, label):
        self.label = label

    def __repr__(self):
        return self.label


NO_SUCH = _Sentinel("NO_SUCH")
END_OF_MIB = _Sentinel("END_OF_MIB")


@dataclass(frozen=True)
class SnmpResponse:
    version: int
    community: str = field(repr=False)
    request_id: int
    error_status: int
    error_index: int
    varbinds: list
    no_such_objects: frozenset[int] = frozenset()


@dataclass(frozen=True)
class SnmpV3Response:
    version: int
    msg_id: int
    msg_flags: int
    engine_id: bytes
    engine_boots: int
    engine_time: int
    username: str
    context_engine_id: bytes
    context_name: str
    pdu_tag: int
    request_id: int
    error_status: int
    error_index: int
    varbinds: list
    no_such_objects: frozenset[int] = frozenset()


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes((length,))
    parts = []
    while length > 0:
        parts.append(length & 0xFF)
        length >>= 8
    parts.reverse()
    return bytes((0x80 | len(parts),)) + bytes(parts)


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes((tag,)) + _encode_length(len(body)) + body


def _encode_int(value: int) -> bytes:
    if value == 0:
        return _tlv(TAG_INTEGER, b"\x00")
    negative = value < 0
    size = max(1, (value.bit_length() + 8) // 8)
    raw = value.to_bytes(size, "big", signed=True)
    # Trim redundant leading 0x00 or 0xFF bytes while preserving the sign bit.
    while len(raw) > 1:
        if not negative and raw[0] == 0x00 and not (raw[1] & 0x80):
            raw = raw[1:]
        elif negative and raw[0] == 0xFF and (raw[1] & 0x80):
            raw = raw[1:]
        else:
            break
    return _tlv(TAG_INTEGER, raw)


def _encode_subid(num: int) -> bytes:
    if num < 0:
        raise SnmpCodecError(f"Negative OID sub-identifier: {num}")
    if num == 0:
        return b"\x00"
    out = []
    while num > 0:
        out.append(num & 0x7F)
        num >>= 7
    out.reverse()
    for i in range(len(out) - 1):
        out[i] |= 0x80
    return bytes(out)


def encode_oid(oid: str) -> bytes:
    """Encode dotted OID string (e.g. '1.3.6.1.2.1.1.1.0') into BER TLV bytes."""
    raw = (oid or "").strip().lstrip(".")
    if not raw:
        raise SnmpCodecError("OID is empty")
    try:
        parts = [int(p) for p in raw.split(".")]
    except ValueError as exc:
        raise SnmpCodecError(f"Invalid OID: {oid}") from exc
    if len(parts) < 2:
        raise SnmpCodecError(f"OID must have at least two components: {oid}")
    first, second = parts[0], parts[1]
    if first < 0 or first > 2 or second < 0 or (first < 2 and second >= 40):
        raise SnmpCodecError(f"Invalid OID root: {oid}")
    body = bytearray()
    body.extend(_encode_subid(40 * first + second))
    for sub in parts[2:]:
        body.extend(_encode_subid(sub))
    return _tlv(TAG_OID, bytes(body))


def decode_oid(raw: bytes) -> str:
    """Decode BER OID value bytes (without tag/length) into a dotted string."""
    if not raw:
        raise SnmpCodecError("Empty OID value")
    subids = []
    idx = 0
    while idx < len(raw):
        val = 0
        count = 0
        while True:
            if idx >= len(raw):
                raise SnmpCodecError("Truncated OID sub-identifier")
            byte = raw[idx]
            idx += 1
            count += 1
            if count > 8:
                raise SnmpCodecError("OID sub-identifier too large")
            val = (val << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                break
        subids.append(val)
    first_sub = subids[0]
    if first_sub < 40:
        head = [0, first_sub]
    elif first_sub < 80:
        head = [1, first_sub - 40]
    else:
        head = [2, first_sub - 80]
    return ".".join(str(x) for x in (*head, *subids[1:]))


def _read_tlv_span(buf: bytes, offset: int):
    """Read BER TLV at `offset` -> (tag, val_start, val_end, next_offset)."""
    if offset >= len(buf):
        raise SnmpCodecError("Unexpected end of BER buffer")
    tag = buf[offset]
    offset += 1
    if offset >= len(buf):
        raise SnmpCodecError("Truncated BER length")
    len_byte = buf[offset]
    offset += 1
    if len_byte == 0x80:
        raise SnmpCodecError("Indefinite BER length is not allowed in SNMP")
    if len_byte < 0x80:
        length = len_byte
    else:
        num_octets = len_byte & 0x7F
        if num_octets > 4 or offset + num_octets > len(buf):
            raise SnmpCodecError("Invalid BER extended length")
        length = int.from_bytes(buf[offset:offset + num_octets], "big")
        offset += num_octets
    end = offset + length
    if end > len(buf):
        raise SnmpCodecError("Truncated BER value")
    return tag, offset, end, end


def _read_tlv(buf: bytes, offset: int):
    tag, start, end, next_off = _read_tlv_span(buf, offset)
    return tag, buf[start:end], next_off


def _decode_int(raw: bytes, signed: bool = True) -> int:
    if not raw:
        raise SnmpCodecError("Empty integer")
    return int.from_bytes(raw, "big", signed=signed)


def _decode_value(tag: int, raw: bytes) -> Any:
    if tag == TAG_INTEGER:
        if len(raw) > 8:
            raise SnmpCodecError("INTEGER exceeds 64-bit bound")
        return _decode_int(raw, signed=True)
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS):
        if len(raw) > 5:
            raise SnmpCodecError("32-bit unsigned value exceeds bound")
        val = _decode_int(raw, signed=False)
        if val >= (1 << 32):
            raise SnmpCodecError("32-bit unsigned value overflow")
        return val
    if tag == TAG_COUNTER64:
        if len(raw) > 9:
            raise SnmpCodecError("Counter64 exceeds bound")
        val = _decode_int(raw, signed=False)
        if val >= (1 << 64):
            raise SnmpCodecError("Counter64 overflow")
        return val
    if tag in (TAG_OCTET_STRING, TAG_OPAQUE):
        return raw
    if tag == TAG_NULL:
        return None
    if tag == TAG_OID:
        return decode_oid(raw)
    if tag == TAG_IP_ADDRESS:
        if len(raw) == 4:
            return ".".join(str(b) for b in raw)
        return raw.hex()
    if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE):
        return NO_SUCH
    if tag == TAG_END_OF_MIB_VIEW:
        return END_OF_MIB
    return raw


def _build_pdu_tlv(pdu_tag: int, request_id: int, field1: int, field2: int, oids, allow_empty: bool = False) -> bytes:
    if not oids and not allow_empty:
        raise SnmpCodecError("At least one OID is required")
    varbind_list = bytearray()
    for oid in (oids or ()):
        vb = encode_oid(oid) + _tlv(TAG_NULL, b"")
        varbind_list.extend(_tlv(TAG_SEQUENCE, vb))
    pdu_body = (
        _encode_int(request_id)
        + _encode_int(field1)
        + _encode_int(field2)
        + _tlv(TAG_SEQUENCE, bytes(varbind_list))
    )
    return _tlv(pdu_tag, pdu_body)


def _parse_pdu_body(pdu_body: bytes) -> tuple:
    p_pos = 0
    r_tag, r_raw, p_pos = _read_tlv(pdu_body, p_pos)
    es_tag, es_raw, p_pos = _read_tlv(pdu_body, p_pos)
    ei_tag, ei_raw, p_pos = _read_tlv(pdu_body, p_pos)
    vb_tag, vb_raw, p_pos = _read_tlv(pdu_body, p_pos)
    if r_tag != TAG_INTEGER or es_tag != TAG_INTEGER or ei_tag != TAG_INTEGER or vb_tag != TAG_SEQUENCE:
        raise SnmpCodecError("Malformed SNMP PDU header")

    request_id = _decode_int(r_raw, signed=True)
    error_status = _decode_int(es_raw, signed=True)
    error_index = _decode_int(ei_raw, signed=True)

    varbinds = []
    no_such_objects = set()
    v_pos = 0
    while v_pos < len(vb_raw):
        item_tag, item_body, v_pos = _read_tlv(vb_raw, v_pos)
        if item_tag != TAG_SEQUENCE:
            raise SnmpCodecError("Malformed VarBind entry")
        oid_tag, oid_raw, i_pos = _read_tlv(item_body, 0)
        if oid_tag != TAG_OID:
            raise SnmpCodecError("VarBind missing OID")
        oid = decode_oid(oid_raw)
        val_tag, val_raw, _ = _read_tlv(item_body, i_pos)
        # Preserve the existing sentinel for all consumers, but distinguish
        # inaccessible objects from an absent instance for address coverage.
        if val_tag == TAG_NO_SUCH_OBJECT:
            no_such_objects.add(len(varbinds))
        varbinds.append((oid, _decode_value(val_tag, val_raw)))
    return request_id, error_status, error_index, varbinds, frozenset(no_such_objects)


def _build_pdu_packet(pdu_tag: int, community: str, request_id: int, field1: int, field2: int, oids) -> bytes:
    pdu_tlv = _build_pdu_tlv(pdu_tag, request_id, field1, field2, oids, allow_empty=False)
    comm_bytes = (community or "").encode("utf-8")
    msg_body = _encode_int(SNMP_V2C) + _tlv(TAG_OCTET_STRING, comm_bytes) + pdu_tlv
    return _tlv(TAG_SEQUENCE, msg_body)


def build_get_request(community: str, request_id: int, oids) -> bytes:
    """Build an SNMPv2c GetRequest-PDU packet."""
    return _build_pdu_packet(TAG_GET_REQUEST, community, request_id, 0, 0, oids)


def build_getnext_request(community: str, request_id: int, oids) -> bytes:
    """Build an SNMPv2c GetNextRequest-PDU packet."""
    return _build_pdu_packet(TAG_GETNEXT_REQUEST, community, request_id, 0, 0, oids)


def build_getbulk_request(
    community: str, request_id: int, oids, non_repeaters: int = 0, max_repetitions: int = 20
) -> bytes:
    """Build an SNMPv2c GetBulkRequest-PDU packet."""
    return _build_pdu_packet(
        TAG_GETBULK_REQUEST,
        community,
        request_id,
        max(0, int(non_repeaters)),
        max(1, int(max_repetitions)),
        oids,
    )


def parse_response(packet: bytes) -> SnmpResponse:
    """Decode an SNMPv2c GetResponse-PDU packet."""
    if not isinstance(packet, (bytes, bytearray)) or not packet:
        raise SnmpCodecError("Empty SNMP packet")
    msg_tag, msg_body, end = _read_tlv(bytes(packet), 0)
    if msg_tag != TAG_SEQUENCE or end != len(packet):
        raise SnmpCodecError("Invalid outer SNMP SEQUENCE")

    pos = 0
    v_tag, v_raw, pos = _read_tlv(msg_body, pos)
    if v_tag != TAG_INTEGER:
        raise SnmpCodecError("Missing SNMP version")
    version = _decode_int(v_raw, signed=True)
    if version != SNMP_V2C:
        raise SnmpCodecError(f"Unsupported SNMP version: {version}")

    c_tag, c_raw, pos = _read_tlv(msg_body, pos)
    if c_tag != TAG_OCTET_STRING:
        raise SnmpCodecError("Missing SNMP community")
    community = c_raw.decode("utf-8", errors="replace")

    pdu_tag, pdu_body, pos = _read_tlv(msg_body, pos)
    if pdu_tag != TAG_GET_RESPONSE:
        raise SnmpCodecError(f"Unexpected SNMP PDU tag: 0x{pdu_tag:02x}")

    request_id, error_status, error_index, varbinds, no_such_objects = _parse_pdu_body(pdu_body)
    return SnmpResponse(
        version=version,
        community=community,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
        no_such_objects=no_such_objects,
    )


# ---------- SNMPv3 USM (RFC 3412 / RFC 3414 / RFC 3826 / RFC 7860) ----------


def _auth_spec(auth_protocol: str) -> tuple:
    proto = (auth_protocol or "SHA-256").strip().upper()
    if proto in ("SHA1", "SHA-1"):
        proto = "SHA"
    spec = _AUTH_SPECS.get(proto)
    if spec is None:
        raise SnmpCodecError(f"Unsupported SNMPv3 auth protocol: {auth_protocol}")
    return spec


def auth_mac_length(auth_protocol: str) -> int:
    return _auth_spec(auth_protocol)[1]


def password_to_key(password, auth_protocol: str) -> bytes:
    """RFC 3414 Appendix A.2 passphrase-to-master-key (Ku) expansion over 1,048,576 bytes."""
    raw = password.encode("utf-8") if isinstance(password, str) else bytes(password or b"")
    if not raw:
        raise SnmpCodecError("SNMPv3 USM password cannot be empty")
    hash_fn, _ = _auth_spec(auth_protocol)
    h = hash_fn()
    block = raw * max(1, 65536 // len(raw))
    remaining = 1048576
    while remaining >= len(block):
        h.update(block)
        remaining -= len(block)
    if remaining:
        full, tail = divmod(remaining, len(raw))
        if full:
            h.update(raw * full)
        if tail:
            h.update(raw[:tail])
    return h.digest()


def localize_key(ku: bytes, engine_id: bytes, auth_protocol: str) -> bytes:
    """RFC 3414 §2.6 key localization: Kul = H(Ku || engineID || Ku)."""
    hash_fn, _ = _auth_spec(auth_protocol)
    h = hash_fn()
    h.update(ku)
    h.update(bytes(engine_id or b""))
    h.update(ku)
    return h.digest()


def derive_auth_key(password: str, engine_id: bytes, auth_protocol: str) -> bytes:
    """Derive and cache localized USM authentication key (Kul_auth)."""
    proto = (auth_protocol or "SHA-256").strip().upper()
    eng = bytes(engine_id or b"")
    cache_key = ("auth", proto, password, eng)
    with _KEY_CACHE_LOCK:
        hit = _KEY_CACHE.get(cache_key)
        if hit is not None:
            return hit
    ku = password_to_key(password, proto)
    kul = localize_key(ku, eng, proto)
    with _KEY_CACHE_LOCK:
        if len(_KEY_CACHE) >= _KEY_CACHE_MAX:
            _KEY_CACHE.pop(next(iter(_KEY_CACHE)), None)
        _KEY_CACHE[cache_key] = kul
    return kul


def derive_priv_key(password: str, engine_id: bytes, auth_protocol: str, priv_protocol: str) -> bytes:
    """Derive and cache localized USM privacy key (Kul_priv), extending per Blumenthal for AES-192/256."""
    a_proto = (auth_protocol or "SHA-256").strip().upper()
    p_proto = (priv_protocol or "AES").strip().upper()
    if p_proto in ("AES-128", "AES128"):
        p_proto = "AES"
    needed = _PRIV_KEY_BYTES.get(p_proto)
    if needed is None:
        raise SnmpCodecError(f"Unsupported SNMPv3 privacy protocol: {priv_protocol}")
    eng = bytes(engine_id or b"")
    cache_key = ("priv", a_proto, p_proto, password, eng)
    with _KEY_CACHE_LOCK:
        hit = _KEY_CACHE.get(cache_key)
        if hit is not None:
            return hit
    ku = password_to_key(password, a_proto)
    kul = localize_key(ku, eng, a_proto)
    while len(kul) < needed:
        ku_ext = password_to_key(kul, a_proto)
        kul = kul + localize_key(ku_ext, eng, a_proto)
    out = kul[:needed]
    with _KEY_CACHE_LOCK:
        if len(_KEY_CACHE) >= _KEY_CACHE_MAX:
            _KEY_CACHE.pop(next(iter(_KEY_CACHE)), None)
        _KEY_CACHE[cache_key] = out
    return out


def compute_usm_mac(auth_key: bytes, packet_with_zero_mac: bytes, auth_protocol: str) -> bytes:
    hash_fn, mac_len = _auth_spec(auth_protocol)
    return hmac.new(auth_key, packet_with_zero_mac, hash_fn).digest()[:mac_len]


def build_v3_discovery_request(msg_id: int, request_id: int, max_size: int = 65507) -> bytes:
    """Build an RFC 3414 §4 unauthenticated authoritative-engine discovery GetRequest packet."""
    return build_v3_request(
        TAG_GET_REQUEST,
        msg_id=msg_id,
        request_id=request_id,
        oids=(),
        engine_id=b"",
        engine_boots=0,
        engine_time=0,
        sec_level="noAuthNoPriv",
        username="",
        max_size=max_size,
        allow_empty_oids=True,
    )


def build_v3_request(
    pdu_tag: int,
    *,
    msg_id: int,
    request_id: int,
    oids,
    engine_id: bytes,
    engine_boots: int,
    engine_time: int,
    sec_level: str = "noAuthNoPriv",
    username: str = "",
    auth_protocol: str = "SHA-256",
    auth_key: bytes = b"",
    encrypt_fn: Optional[Callable[[bytes], tuple]] = None,
    context_engine_id: Optional[bytes] = None,
    context_name: str = "",
    field1: int = 0,
    field2: int = 0,
    max_size: int = 65507,
    allow_empty_oids: bool = False,
) -> bytes:
    """Build an SNMPv3 USM request packet (noAuthNoPriv, authNoPriv, or authPriv)."""
    use_auth = sec_level in ("authNoPriv", "authPriv")
    use_priv = sec_level == "authPriv"
    if use_priv and not use_auth:
        raise SnmpCodecError("SNMPv3 privacy requires authentication (authPriv)")

    flags = MSG_FLAG_REPORTABLE | (MSG_FLAG_AUTH if use_auth else 0) | (MSG_FLAG_PRIV if use_priv else 0)
    ctx_eng = bytes(engine_id if context_engine_id is None else context_engine_id)
    ctx_name_bytes = (context_name or "").encode("utf-8")

    pdu_tlv = _build_pdu_tlv(pdu_tag, request_id, field1, field2, oids, allow_empty=allow_empty_oids)
    scoped_pdu = _tlv(
        TAG_SEQUENCE,
        _tlv(TAG_OCTET_STRING, ctx_eng) + _tlv(TAG_OCTET_STRING, ctx_name_bytes) + pdu_tlv,
    )

    priv_params = b""
    if use_priv:
        if encrypt_fn is None:
            raise SnmpCodecError("SNMPv3 authPriv requires an encryption callback")
        encrypted_bytes, priv_params = encrypt_fn(scoped_pdu)
        msg_data_tlv = _tlv(TAG_OCTET_STRING, bytes(encrypted_bytes))
    else:
        msg_data_tlv = scoped_pdu

    mac_len = auth_mac_length(auth_protocol) if use_auth else 0
    if use_auth and not auth_key:
        raise SnmpCodecError("SNMPv3 authentication requires a derived auth_key")

    version_tlv = _encode_int(SNMP_V3)
    global_body = (
        _encode_int(msg_id)
        + _encode_int(max_size)
        + _tlv(TAG_OCTET_STRING, bytes((flags,)))
        + _encode_int(USM_SECURITY_MODEL)
    )
    global_tlv = _tlv(TAG_SEQUENCE, global_body)

    usm_prefix = (
        _tlv(TAG_OCTET_STRING, bytes(engine_id or b""))
        + _encode_int(max(0, int(engine_boots)))
        + _encode_int(max(0, int(engine_time)))
        + _tlv(TAG_OCTET_STRING, (username or "").encode("utf-8"))
        + bytes((TAG_OCTET_STRING,))
        + _encode_length(mac_len)
    )
    usm_suffix = _tlv(TAG_OCTET_STRING, bytes(priv_params))
    usm_body_zero = usm_prefix + (b"\x00" * mac_len) + usm_suffix
    usm_seq_hdr = bytes((TAG_SEQUENCE,)) + _encode_length(len(usm_body_zero))
    usm_seq_zero = usm_seq_hdr + usm_body_zero
    sec_params_hdr = bytes((TAG_OCTET_STRING,)) + _encode_length(len(usm_seq_zero))
    sec_params_tlv = sec_params_hdr + usm_seq_zero

    msg_body = version_tlv + global_tlv + sec_params_tlv + msg_data_tlv
    outer_hdr = bytes((TAG_SEQUENCE,)) + _encode_length(len(msg_body))
    packet = outer_hdr + msg_body

    if not use_auth:
        return packet

    mac_offset = (
        len(outer_hdr)
        + len(version_tlv)
        + len(global_tlv)
        + len(sec_params_hdr)
        + len(usm_seq_hdr)
        + len(usm_prefix)
    )
    mac = compute_usm_mac(auth_key, packet, auth_protocol)
    return packet[:mac_offset] + mac + packet[mac_offset + mac_len:]


def parse_v3_response(
    packet: bytes,
    *,
    auth_protocol: str = "SHA-256",
    auth_key: bytes = b"",
    decrypt_fn: Optional[Callable[[bytes, bytes, int, int], bytes]] = None,
    expected_msg_id: Optional[int] = None,
) -> Optional[SnmpV3Response]:
    """Decode and verify an SNMPv3 GetResponse-PDU or Report-PDU packet."""
    if not isinstance(packet, (bytes, bytearray)) or not packet:
        raise SnmpCodecError("Empty SNMPv3 packet")
    buf = bytes(packet)
    msg_tag, msg_start, msg_end, outer_end = _read_tlv_span(buf, 0)
    if msg_tag != TAG_SEQUENCE or outer_end != len(buf):
        raise SnmpCodecError("Invalid outer SNMPv3 SEQUENCE")

    pos = msg_start
    v_tag, v_start, v_end, pos = _read_tlv_span(buf, pos)
    if v_tag != TAG_INTEGER or _decode_int(buf[v_start:v_end], signed=True) != SNMP_V3:
        raise SnmpCodecError("Not an SNMPv3 packet")

    g_tag, g_start, g_end, pos = _read_tlv_span(buf, pos)
    if g_tag != TAG_SEQUENCE:
        raise SnmpCodecError("Missing SNMPv3 HeaderData")
    g_pos = g_start
    id_tag, id_raw, g_pos = _read_tlv(buf, g_pos)
    ms_tag, _, g_pos = _read_tlv(buf, g_pos)
    fl_tag, fl_raw, g_pos = _read_tlv(buf, g_pos)
    sm_tag, sm_raw, g_pos = _read_tlv(buf, g_pos)
    if (
        id_tag != TAG_INTEGER
        or ms_tag != TAG_INTEGER
        or fl_tag != TAG_OCTET_STRING
        or len(fl_raw) < 1
        or sm_tag != TAG_INTEGER
    ):
        raise SnmpCodecError("Malformed SNMPv3 HeaderData")
    msg_id = _decode_int(id_raw, signed=True)
    if expected_msg_id is not None and msg_id != expected_msg_id:
        return None
    msg_flags = fl_raw[0]
    sec_model = _decode_int(sm_raw, signed=True)
    if sec_model != USM_SECURITY_MODEL:
        raise SnmpCodecError(f"Unsupported SNMPv3 security model: {sec_model}")

    sp_tag, sp_start, sp_end, pos = _read_tlv_span(buf, pos)
    if sp_tag != TAG_OCTET_STRING:
        raise SnmpCodecError("Missing SNMPv3 msgSecurityParameters")
    usm_tag, usm_start, usm_end, sp_next = _read_tlv_span(buf, sp_start)
    if usm_tag != TAG_SEQUENCE or sp_next != sp_end:
        raise SnmpCodecError("Malformed USM security parameters")

    u_pos = usm_start
    eng_tag, eng_raw, u_pos = _read_tlv(buf, u_pos)
    boots_tag, boots_raw, u_pos = _read_tlv(buf, u_pos)
    time_tag, time_raw, u_pos = _read_tlv(buf, u_pos)
    user_tag, user_raw, u_pos = _read_tlv(buf, u_pos)
    auth_tag, auth_start, auth_end, u_pos = _read_tlv_span(buf, u_pos)
    priv_tag, priv_raw, u_pos = _read_tlv(buf, u_pos)
    if (
        eng_tag != TAG_OCTET_STRING
        or boots_tag != TAG_INTEGER
        or time_tag != TAG_INTEGER
        or user_tag != TAG_OCTET_STRING
        or auth_tag != TAG_OCTET_STRING
        or priv_tag != TAG_OCTET_STRING
    ):
        raise SnmpCodecError("Malformed USM fields")

    engine_boots = _decode_int(boots_raw, signed=True)
    engine_time = _decode_int(time_raw, signed=True)
    username = user_raw.decode("utf-8", errors="replace")
    auth_params = buf[auth_start:auth_end]

    if msg_flags & MSG_FLAG_AUTH:
        if not auth_key:
            raise SnmpAuthError("SNMPv3 packet carries auth flag but no auth key was supplied")
        mac_len = auth_mac_length(auth_protocol)
        if len(auth_params) != mac_len:
            raise SnmpAuthError("SNMPv3 USM authentication parameter length mismatch")
        zeroed = buf[:auth_start] + (b"\x00" * mac_len) + buf[auth_end:]
        expected_mac = compute_usm_mac(auth_key, zeroed, auth_protocol)
        if not hmac.compare_digest(auth_params, expected_mac):
            raise SnmpAuthError("SNMPv3 USM HMAC verification failed (wrong auth password or tampered packet)")

    data_tag, data_raw, pos = _read_tlv(buf, pos)
    if msg_flags & MSG_FLAG_PRIV:
        if data_tag != TAG_OCTET_STRING:
            raise SnmpCodecError("Encrypted SNMPv3 ScopedPDU must be an OCTET STRING")
        if decrypt_fn is None:
            raise SnmpCodecError("SNMPv3 encrypted response requires a decryption callback")
        try:
            plain_scoped = decrypt_fn(data_raw, priv_raw, engine_boots, engine_time)
            sc_tag, scoped_body, _ = _read_tlv(plain_scoped, 0)
        except SnmpCodecError as exc:
            raise SnmpPrivError("SNMPv3 decryption failed (wrong privacy password or protocol)") from exc
        if sc_tag != TAG_SEQUENCE:
            raise SnmpPrivError("SNMPv3 decryption failed (wrong privacy password or protocol)")
    else:
        if data_tag != TAG_SEQUENCE:
            raise SnmpCodecError("Malformed plaintext SNMPv3 ScopedPDU")
        scoped_body = data_raw

    try:
        s_pos = 0
        ce_tag, ce_raw, s_pos = _read_tlv(scoped_body, s_pos)
        cn_tag, cn_raw, s_pos = _read_tlv(scoped_body, s_pos)
        if ce_tag != TAG_OCTET_STRING or cn_tag != TAG_OCTET_STRING:
            raise SnmpCodecError("Malformed SNMPv3 ScopedPDU context fields")
        pdu_tag, pdu_body, _ = _read_tlv(scoped_body, s_pos)
        if pdu_tag not in (TAG_GET_RESPONSE, TAG_REPORT):
            raise SnmpCodecError(f"Unexpected SNMPv3 PDU tag: 0x{pdu_tag:02x}")

        request_id, error_status, error_index, varbinds, no_such_objects = _parse_pdu_body(pdu_body)
    except SnmpCodecError as exc:
        # A wrong privacy key can produce a valid outer SEQUENCE by chance, yet fail
        # while decoding its context, PDU or varbinds. Keep that rejection a privacy error.
        if msg_flags & MSG_FLAG_PRIV:
            raise SnmpPrivError("SNMPv3 decryption failed (wrong privacy password or protocol)") from exc
        raise
    return SnmpV3Response(
        version=SNMP_V3,
        msg_id=msg_id,
        msg_flags=msg_flags,
        engine_id=eng_raw,
        engine_boots=engine_boots,
        engine_time=engine_time,
        username=username,
        context_engine_id=ce_raw,
        context_name=cn_raw.decode("utf-8", errors="replace"),
        pdu_tag=pdu_tag,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
        no_such_objects=no_such_objects,
    )
