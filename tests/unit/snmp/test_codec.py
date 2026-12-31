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
                ("1.3.6.1.2.1.101.0", codec._tlv(codec.TAG_NO_SUCH_INSTANCE, b"")),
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
        self.assertIs(vals["1.3.6.1.2.1.101.0"], codec.NO_SUCH)
        self.assertEqual([resp.varbinds[i][0] for i in resp.no_such_objects], ["1.3.6.1.2.1.99.0"])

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

    def test_v3_rfc3414_key_localization_and_fips46_des(self):
        from infrastructure.snmp import v3_crypto

        eng = bytes.fromhex("000000000000000000000002")
        self.assertEqual(codec.derive_auth_key("maplesyrup", eng, "MD5").hex(), "526f5eed9fcce26f8964c2930787d82b")
        self.assertEqual(
            codec.derive_auth_key("maplesyrup", eng, "SHA").hex(),
            "6695febc9288e36282235fc7151f128497b38f3f",
        )
        ct = v3_crypto.des_cbc_encrypt(bytes.fromhex("0123456789ABCDEF"), b"\x00" * 8, bytes.fromhex("4E6F772069732074"))
        self.assertEqual(ct.hex().upper(), "3FA40E8A984D4815")
        self.assertEqual(v3_crypto.des_cbc_decrypt(bytes.fromhex("0123456789ABCDEF"), b"\x00" * 8, ct), b"Now is t")

    def test_v3_usm_all_security_levels_protocols_and_tamper_detection(self):
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp import v3_crypto

        eng = b"\x80\x00\x00\x09\x03\x00\x11\x22\x33\x44\x55"
        disc = codec.build_v3_discovery_request(msg_id=101, request_id=202)
        parsed_disc = codec.parse_v3_response(
            disc.replace(bytes((codec.TAG_GET_REQUEST,)), bytes((codec.TAG_REPORT,)), 1)
        )
        self.assertEqual((parsed_disc.msg_id, parsed_disc.pdu_tag, parsed_disc.engine_id), (101, codec.TAG_REPORT, b""))

        for auth_p in ("MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512"):
            for priv_p in ("DES", "AES", "AES-192", "AES-256"):
                ak = codec.derive_auth_key("VaultAuth#2026", eng, auth_p)
                pk = codec.derive_priv_key("VaultPriv#2026", eng, auth_p, priv_p)
                pkt = codec.build_v3_request(
                    codec.TAG_GET_RESPONSE,
                    msg_id=5001,
                    request_id=7001,
                    oids=("1.3.6.1.2.1.1.1.0",),
                    engine_id=eng,
                    engine_boots=5,
                    engine_time=9999,
                    sec_level="authPriv",
                    username="bdren-mon",
                    auth_protocol=auth_p,
                    auth_key=ak,
                    context_name="SystemOwner",
                    encrypt_fn=lambda spdu, pp=priv_p, k=pk: v3_crypto.encrypt_scoped_pdu(
                        spdu, priv_protocol=pp, priv_key=k, engine_boots=5, engine_time=9999
                    ),
                )
                self.assertIsNone(codec.parse_v3_response(pkt, expected_msg_id=9999))
                resp = codec.parse_v3_response(
                    pkt,
                    auth_protocol=auth_p,
                    auth_key=ak,
                    expected_msg_id=5001,
                    decrypt_fn=lambda data, salt, b, t, pp=priv_p, k=pk: v3_crypto.decrypt_scoped_pdu(
                        data, salt, priv_protocol=pp, priv_key=k, engine_boots=b, engine_time=t
                    ),
                )
                self.assertEqual((resp.msg_id, resp.request_id, resp.context_name), (5001, 7001, "SystemOwner"))

                wrong_ak = codec.derive_auth_key("WrongAuth#2026", eng, auth_p)
                with self.assertRaises(codec.SnmpAuthError):
                    codec.parse_v3_response(pkt, auth_protocol=auth_p, auth_key=wrong_ak, expected_msg_id=5001)

                wrong_pk = codec.derive_priv_key("WrongPriv#2026", eng, auth_p, priv_p)
                with self.assertRaises(codec.SnmpPrivError):
                    codec.parse_v3_response(
                        pkt,
                        auth_protocol=auth_p,
                        auth_key=ak,
                        expected_msg_id=5001,
                        decrypt_fn=lambda data, salt, b, t, pp=priv_p, k=wrong_pk: v3_crypto.decrypt_scoped_pdu(
                            data, salt, priv_protocol=pp, priv_key=k, engine_boots=b, engine_time=t
                        ),
                    )

        tgt = SnmpTarget(
            ip="10.0.0.1", port=161, version="v3", sec_level="authPriv",
            username="u", auth_password="secret-auth-pw", priv_password="secret-priv-pw",
        )
        self.assertNotIn("secret-auth-pw", repr(tgt))
        self.assertNotIn("secret-priv-pw", repr(tgt))

    def test_v3_rejects_malformed_inner_decrypted_scoped_pdu_as_privacy_error(self):
        # A wrong privacy key can randomly decode to a valid outer SEQUENCE. Its inner
        # BER, context or PDU still must be rejected as a privacy failure, not generic BER.
        eng = b"test-engine"
        auth_key = codec.derive_auth_key("synthetic-auth-key", eng, "SHA-256")
        packet = codec.build_v3_request(
            codec.TAG_GET_RESPONSE, msg_id=5, request_id=6, oids=("1.3.6.1.2.1.1.1.0",),
            engine_id=eng, engine_boots=1, engine_time=2, sec_level="authPriv",
            username="fixture", auth_key=auth_key, encrypt_fn=lambda scoped: (b"ciphertext", b"salt"),
        )
        contexts = codec._tlv(codec.TAG_OCTET_STRING, eng) + codec._tlv(codec.TAG_OCTET_STRING, b"")
        malformed = (
            b"\x04\xff",  # valid outer SEQUENCE, invalid inner BER length
            codec._tlv(codec.TAG_INTEGER, b"\x01") + codec._tlv(codec.TAG_OCTET_STRING, b""),
            contexts + codec._tlv(codec.TAG_GET_REQUEST, b""),
            contexts + codec._tlv(codec.TAG_GET_RESPONSE, b"\x02\xff"),
        )
        for body in malformed:
            with self.subTest(body=body), self.assertRaises(codec.SnmpPrivError):
                codec.parse_v3_response(packet, auth_key=auth_key, expected_msg_id=5,
                                        decrypt_fn=lambda *_args: codec._tlv(codec.TAG_SEQUENCE, body))

    def test_v3_malformed_plaintext_scoped_pdu_remains_codec_error(self):
        packet = codec.build_v3_request(
            codec.TAG_GET_REQUEST, msg_id=5, request_id=6, oids=("1.3.6.1.2.1.1.1.0",),
            engine_id=b"test-engine", engine_boots=1, engine_time=2,
        )
        with self.assertRaises(codec.SnmpCodecError) as error:
            codec.parse_v3_response(packet, expected_msg_id=5)
        self.assertNotIsInstance(error.exception, codec.SnmpPrivError)

    def test_v3_client_discovery_two_stage_time_sync_and_spoof_rejection(self):
        from domain.shared.errors import OperationFailed
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp import client as client_mod
        from infrastructure.snmp import v3_crypto

        eng = b"\x80\x00\x00\x09\x03\xaa\xbb\xcc"
        auth_pw, priv_pw = "CiscoAuth#9006", "CiscoPriv#9006"
        ak = codec.derive_auth_key(auth_pw, eng, "SHA-256")
        pk = codec.derive_priv_key(priv_pw, eng, "SHA-256", "AES-256")

        def _make_v3_reply(msg_id, req_id, pdu_tag, varbinds, *, boots=7, eng_time=1200, flags=0):
            vb_bytes = bytearray()
            for oid, enc_val in varbinds:
                vb_bytes.extend(codec._tlv(codec.TAG_SEQUENCE, codec.encode_oid(oid) + enc_val))
            pdu = codec._tlv(
                pdu_tag,
                codec._encode_int(req_id) + codec._encode_int(0) + codec._encode_int(0)
                + codec._tlv(codec.TAG_SEQUENCE, bytes(vb_bytes)),
            )
            scoped = codec._tlv(
                codec.TAG_SEQUENCE,
                codec._tlv(codec.TAG_OCTET_STRING, eng) + codec._tlv(codec.TAG_OCTET_STRING, b"") + pdu,
            )
            priv_params = b""
            if flags & codec.MSG_FLAG_PRIV:
                ct, priv_params = v3_crypto.encrypt_scoped_pdu(
                    scoped, priv_protocol="AES-256", priv_key=pk, engine_boots=boots, engine_time=eng_time
                )
                data_tlv = codec._tlv(codec.TAG_OCTET_STRING, ct)
            else:
                data_tlv = scoped
            use_auth = bool(flags & codec.MSG_FLAG_AUTH)
            mac_len = codec.auth_mac_length("SHA-256") if use_auth else 0
            v_tlv = codec._encode_int(codec.SNMP_V3)
            g_tlv = codec._tlv(
                codec.TAG_SEQUENCE,
                codec._encode_int(msg_id) + codec._encode_int(65507)
                + codec._tlv(codec.TAG_OCTET_STRING, bytes((flags,))) + codec._encode_int(3),
            )
            u_pre = (
                codec._tlv(codec.TAG_OCTET_STRING, eng) + codec._encode_int(boots) + codec._encode_int(eng_time)
                + codec._tlv(codec.TAG_OCTET_STRING, b"xr-admin" if use_auth else b"")
                + bytes((codec.TAG_OCTET_STRING,)) + codec._encode_length(mac_len)
            )
            u_suf = codec._tlv(codec.TAG_OCTET_STRING, priv_params)
            u_body = u_pre + (b"\x00" * mac_len) + u_suf
            u_hdr = bytes((codec.TAG_SEQUENCE,)) + codec._encode_length(len(u_body))
            sp_hdr = bytes((codec.TAG_OCTET_STRING,)) + codec._encode_length(len(u_hdr) + len(u_body))
            m_body = v_tlv + g_tlv + sp_hdr + u_hdr + u_body + data_tlv
            o_hdr = bytes((codec.TAG_SEQUENCE,)) + codec._encode_length(len(m_body))
            pkt = o_hdr + m_body
            if use_auth:
                off = len(o_hdr) + len(v_tlv) + len(g_tlv) + len(sp_hdr) + len(u_hdr) + len(u_pre)
                mac = codec.compute_usm_mac(ak, pkt, "SHA-256")
                pkt = pkt[:off] + mac + pkt[off + mac_len:]
            return pkt

        class FakeV3Socket:
            def __init__(self, mode="ok"):
                self.mode = mode
                self.step = 0
                self.last_pkt = b""

            def settimeout(self, t): pass
            def gettimeout(self): return 2.0
            def close(self): pass

            def sendto(self, pkt, addr):
                self.last_pkt = pkt

            def recvfrom(self, _sz):
                # Peek msg_id and req_id from request header
                _, m_body, _ = codec._read_tlv(self.last_pkt, 0)
                _, _, pos = codec._read_tlv(m_body, 0)
                _, g_body, pos = codec._read_tlv(m_body, pos)
                _, id_raw, _ = codec._read_tlv(g_body, 0)
                msg_id = codec._decode_int(id_raw)
                self.step += 1
                if self.step == 1:
                    # Step 1: Cisco two-stage discovery returns engineID with boots=0, time=0
                    return (
                        _make_v3_reply(msg_id, 0, codec.TAG_REPORT, [(codec.OID_USM_UNKNOWN_ENGINE_IDS, codec._encode_int(1))], boots=0, eng_time=0, flags=0),
                        ("198.51.100.9", 161),
                    )
                if self.step == 2:
                    # Step 2: Authenticated NotInTimeWindows report supplies real boots=7, time=1200
                    return (
                        _make_v3_reply(msg_id, 0, codec.TAG_REPORT, [(codec.OID_USM_NOT_IN_TIME_WINDOWS, codec._encode_int(1))], boots=7, eng_time=1200, flags=codec.MSG_FLAG_AUTH),
                        ("198.51.100.9", 161),
                    )
                # Extract inner request_id by decrypting our sent packet
                parsed_req = codec.parse_v3_response(
                    self.last_pkt.replace(bytes((codec.TAG_GET_REQUEST,)), bytes((codec.TAG_GET_RESPONSE,)), 1) if False else self.last_pkt,
                    auth_protocol="SHA-256",
                    auth_key=ak,
                    decrypt_fn=lambda data, salt, b, t: v3_crypto.decrypt_scoped_pdu(
                        data, salt, priv_protocol="AES-256", priv_key=pk, engine_boots=b, engine_time=t
                    ),
                ) if False else None
                # Decrypt ScopedPDU from sent request to read exact request_id
                _, _, sp_pos = codec._read_tlv(m_body, pos)
                _, enc_raw, _ = codec._read_tlv(m_body, sp_pos)
                _, sp_raw, _ = codec._read_tlv(m_body, pos)
                _, usm_raw, _ = codec._read_tlv(sp_raw, 0)
                u_p = 0
                for _ in range(5):
                    _, _, u_p = codec._read_tlv(usm_raw, u_p)
                _, salt_raw, _ = codec._read_tlv(usm_raw, u_p)
                plain_sc = v3_crypto.decrypt_scoped_pdu(enc_raw, salt_raw, priv_protocol="AES-256", priv_key=pk, engine_boots=7, engine_time=1200)
                _, sc_b, _ = codec._read_tlv(plain_sc, 0)
                s_p = 0
                _, _, s_p = codec._read_tlv(sc_b, s_p)
                _, _, s_p = codec._read_tlv(sc_b, s_p)
                _, pdu_b, _ = codec._read_tlv(sc_b, s_p)
                _, req_raw, _ = codec._read_tlv(pdu_b, 0)
                req_id = codec._decode_int(req_raw)
                if self.mode == "spoof_unauth":
                    return (
                        _make_v3_reply(msg_id, req_id, codec.TAG_GET_RESPONSE, [("1.3.6.1.2.1.1.5.0", codec._tlv(codec.TAG_OCTET_STRING, b"spoof"))], flags=0),
                        ("198.51.100.9", 161),
                    )
                return (
                    _make_v3_reply(
                        msg_id, req_id, codec.TAG_GET_RESPONSE,
                        [("1.3.6.1.2.1.1.5.0", codec._tlv(codec.TAG_OCTET_STRING, b"asr9006-core"))],
                        flags=codec.MSG_FLAG_AUTH | codec.MSG_FLAG_PRIV,
                    ),
                    ("198.51.100.9", 161),
                )

        client_mod._V3_ENGINE_CACHE.clear()
        cli = client_mod.UdpSnmpClient()
        tgt = SnmpTarget(
            ip="198.51.100.9", port=161, version="v3", sec_level="authPriv",
            username="xr-admin", auth_protocol="SHA-256", auth_password=auth_pw,
            priv_protocol="AES-256", priv_password=priv_pw,
        )
        res = cli._get(FakeV3Socket("ok"), ("198.51.100.9", 161), "198.51.100.9", tgt, ("1.3.6.1.2.1.1.5.0",))
        self.assertEqual(res["1.3.6.1.2.1.1.5.0"], b"asr9006-core")

        client_mod._V3_ENGINE_CACHE.clear()
        with self.assertRaises(OperationFailed):
            cli._get(FakeV3Socket("spoof_unauth"), ("198.51.100.9", 161), "198.51.100.9", tgt, ("1.3.6.1.2.1.1.5.0",))


if __name__ == "__main__":
    unittest.main()
