"""Unit tests for the pure-Python ASN.1/BER SNMPv2c codec (domain/snmp/codec.py)."""
import unittest

from domain.snmp import codec


def _build_response_packet(community, req_id, varbinds, error_status=0, error_index=0, version=1):
    vb_bytes = bytearray()
    for oid, encoded_val in varbinds:
        vb_bytes.extend(codec._tlv(codec.TAG_SEQUENCE, codec.encode_oid(oid) + encoded_val))
    pdu = (
        codec._encode_int(req_id)
        + codec._encode_int(error_status)
        + codec._encode_int(error_index)
        + codec._tlv(codec.TAG_SEQUENCE, bytes(vb_bytes))
    )
    msg = (
        codec._encode_int(version)
        + codec._tlv(codec.TAG_OCTET_STRING, community.encode("utf-8"))
        + codec._tlv(codec.TAG_GET_RESPONSE, pdu)
    )
    return codec._tlv(codec.TAG_SEQUENCE, msg)


class CodecTests(unittest.TestCase):
    def test_oid_roundtrip_including_large_subids_and_iso_2(self):
        for oid in (
            "1.3.6.1.2.1.1.1.0",
            "1.0.8802.1.1.2.1.4.1.1.9",
            "1.3.6.1.4.1.2011.5.25.19",
            "2.16.840.1.113730",
            "1.3.6.1.4.1.14988.1.1.4.4.0",
        ):
            encoded = codec.encode_oid(oid)
            tag, body, end = codec._read_tlv(encoded, 0)
            self.assertEqual(tag, codec.TAG_OID)
            self.assertEqual(end, len(encoded))
            self.assertEqual(codec.decode_oid(body), oid)

    def test_invalid_oids_rejected(self):
        for bad in ("", "1", "3.1.2", "1.40.2", "1.3.abc", "1.3.-1"):
            with self.subTest(bad=bad), self.assertRaises(codec.SnmpCodecError):
                codec.encode_oid(bad)

    def test_build_get_getnext_getbulk_requests(self):
        for pkt in (
            codec.build_get_request("public", 42, ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"]),
            codec.build_getnext_request("ro-comm", 1001, ["1.3.6.1.2.1.2.2.1.2"]),
            codec.build_getbulk_request("ro-comm", 777777, ["1.3.6.1.2.1.2.2.1.8"], non_repeaters=0, max_repetitions=20),
        ):
            tag, body, end = codec._read_tlv(pkt, 0)
            self.assertEqual(tag, codec.TAG_SEQUENCE)
            self.assertEqual(end, len(pkt))
            v_tag, v_raw, pos = codec._read_tlv(body, 0)
            self.assertEqual(v_tag, codec.TAG_INTEGER)
            self.assertEqual(codec._decode_int(v_raw), codec.SNMP_V2C)
            c_tag, _, pos = codec._read_tlv(body, pos)
            self.assertEqual(c_tag, codec.TAG_OCTET_STRING)

    def test_parse_response_all_types_and_sentinels(self):
        mac_bytes = b"\x00\x1a\x2b\x3c\x4d\x5e"
        pkt = _build_response_packet(
            "bdren-ro",
            123456,
            [
                ("1.3.6.1.2.1.1.1.0", codec._tlv(codec.TAG_OCTET_STRING, b"Cisco IOS")),
                ("1.3.6.1.2.1.1.2.0", codec.encode_oid("1.3.6.1.4.1.9.1.1208")),
                ("1.3.6.1.2.1.1.3.0", codec._tlv(codec.TAG_TIMETICKS, (98765432).to_bytes(4, "big"))),
                ("1.3.6.1.2.1.2.2.1.4.1", codec._encode_int(1500)),
                ("1.3.6.1.2.1.2.2.1.5.1", codec._tlv(codec.TAG_GAUGE32, (1000000000).to_bytes(4, "big"))),
                ("1.3.6.1.2.1.2.2.1.6.1", codec._tlv(codec.TAG_OCTET_STRING, mac_bytes)),
                ("1.3.6.1.2.1.31.1.1.1.6.1", codec._tlv(codec.TAG_COUNTER64, (1 << 40).to_bytes(6, "big"))),
                ("1.3.6.1.2.1.4.20.1.1.10.0.0.1", codec._tlv(codec.TAG_IP_ADDRESS, bytes((10, 0, 0, 1)))),
                ("1.3.6.1.2.1.99.0", codec._tlv(codec.TAG_NO_SUCH_OBJECT, b"")),
                ("1.3.6.1.2.1.100.0", codec._tlv(codec.TAG_END_OF_MIB_VIEW, b"")),
            ],
            error_status=0,
            error_index=0,
        )
        resp = codec.parse_response(pkt)
        self.assertEqual(resp.community, "bdren-ro")
        self.assertEqual(resp.request_id, 123456)
        self.assertEqual(resp.error_status, 0)
        vals = dict(resp.varbinds)
        self.assertEqual(vals["1.3.6.1.2.1.1.1.0"], b"Cisco IOS")
        self.assertEqual(vals["1.3.6.1.2.1.1.2.0"], "1.3.6.1.4.1.9.1.1208")
        self.assertEqual(vals["1.3.6.1.2.1.1.3.0"], 98765432)
        self.assertEqual(vals["1.3.6.1.2.1.2.2.1.4.1"], 1500)
        self.assertEqual(vals["1.3.6.1.2.1.2.2.1.5.1"], 1000000000)
        self.assertEqual(vals["1.3.6.1.2.1.2.2.1.6.1"], mac_bytes)
        self.assertEqual(vals["1.3.6.1.2.1.31.1.1.1.6.1"], 1 << 40)
        self.assertEqual(vals["1.3.6.1.2.1.4.20.1.1.10.0.0.1"], "10.0.0.1")
        self.assertIs(vals["1.3.6.1.2.1.99.0"], codec.NO_SUCH)
        self.assertIs(vals["1.3.6.1.2.1.100.0"], codec.END_OF_MIB)

    def test_negative_and_zero_integer_encoding(self):
        for n in (0, 1, -1, 127, 128, -128, -129, 65535, -65535):
            enc = codec._encode_int(n)
            tag, body, _ = codec._read_tlv(enc, 0)
            self.assertEqual(tag, codec.TAG_INTEGER)
            self.assertEqual(codec._decode_int(body, signed=True), n)

    def test_malformed_or_v1_packet_raises(self):
        with self.assertRaises(codec.SnmpCodecError):
            codec.parse_response(b"")
        with self.assertRaises(codec.SnmpCodecError):
            codec.parse_response(b"\x30\x05\x02\x01")
        v1 = _build_response_packet("public", 1, [("1.3.6.1.2.1.1.1.0", codec._tlv(codec.TAG_NULL, b""))], version=0)
        with self.assertRaises(codec.SnmpCodecError):
            codec.parse_response(v1)

    def test_oversized_integer_and_repr_hides_community(self):
        with self.assertRaises(codec.SnmpCodecError):
            codec._decode_value(codec.TAG_TIMETICKS, b"\x01\x00\x00\x00\x00")
        with self.assertRaises(codec.SnmpCodecError):
            codec._decode_value(codec.TAG_INTEGER, b"\x01" * 9)
        resp = codec.SnmpResponse(1, "top-secret-comm", 1, 0, 0, [])
        self.assertNotIn("top-secret-comm", repr(resp))
        from domain.snmp.entities import SnmpTarget
        tgt = SnmpTarget(ip="10.0.0.1", port=161, community="top-secret-comm")
        self.assertNotIn("top-secret-comm", repr(tgt))


if __name__ == "__main__":
    unittest.main()
