"""Pure-Python ASN.1/BER codec for read-only SNMPv2c (RFC 3416).

Supports GetRequest (0xA0), GetNextRequest (0xA1), GetResponse (0xA2) and GetBulkRequest (0xA5).
Never builds SetRequest packets.
"""
from dataclasses import dataclass, field
from typing import Any

SNMP_V2C = 1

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
    """Raised when an SNMPv2c packet or OID cannot be encoded or decoded."""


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


def _read_tlv(buf: bytes, offset: int):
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
    return tag, buf[offset:end], end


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


def _build_pdu_packet(pdu_tag: int, community: str, request_id: int, field1: int, field2: int, oids) -> bytes:
    if not oids:
        raise SnmpCodecError("At least one OID is required")
    varbind_list = bytearray()
    for oid in oids:
        vb = encode_oid(oid) + _tlv(TAG_NULL, b"")
        varbind_list.extend(_tlv(TAG_SEQUENCE, vb))
    pdu_body = (
        _encode_int(request_id)
        + _encode_int(field1)
        + _encode_int(field2)
        + _tlv(TAG_SEQUENCE, bytes(varbind_list))
    )
    comm_bytes = (community or "").encode("utf-8")
    msg_body = _encode_int(SNMP_V2C) + _tlv(TAG_OCTET_STRING, comm_bytes) + _tlv(pdu_tag, pdu_body)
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

    p_pos = 0
    r_tag, r_raw, p_pos = _read_tlv(pdu_body, p_pos)
    es_tag, es_raw, p_pos = _read_tlv(pdu_body, p_pos)
    ei_tag, ei_raw, p_pos = _read_tlv(pdu_body, p_pos)
    vb_tag, vb_raw, p_pos = _read_tlv(pdu_body, p_pos)
    if r_tag != TAG_INTEGER or es_tag != TAG_INTEGER or ei_tag != TAG_INTEGER or vb_tag != TAG_SEQUENCE:
        raise SnmpCodecError("Malformed GetResponse PDU header")

    request_id = _decode_int(r_raw, signed=True)
    error_status = _decode_int(es_raw, signed=True)
    error_index = _decode_int(ei_raw, signed=True)

    varbinds = []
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
        varbinds.append((oid, _decode_value(val_tag, val_raw)))

    return SnmpResponse(
        version=version,
        community=community,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
    )
