"""SNMP UDP peer and v2c request identity checks; all sockets are mocked."""

import unittest
from unittest.mock import Mock, patch

from domain.shared.errors import OperationFailed
from domain.snmp import codec
from domain.snmp.entities import SnmpTarget
from infrastructure.snmp.client import UdpSnmpClient


OID = "1.3.6.1.2.1.1.5.0"


def response(community, value=b"accepted", *, req_id=42, version=codec.SNMP_V2C):
    if isinstance(community, str):
        community = community.encode("utf-8")
    vb = codec._tlv(codec.TAG_SEQUENCE, codec.encode_oid(OID) + codec._tlv(codec.TAG_OCTET_STRING, value))
    body = (
        codec._encode_int(req_id) + codec._encode_int(0) + codec._encode_int(0)
        + codec._tlv(codec.TAG_SEQUENCE, vb)
    )
    return codec._tlv(codec.TAG_SEQUENCE, (
        codec._encode_int(version)
        + codec._tlv(codec.TAG_OCTET_STRING, community)
        + codec._tlv(codec.TAG_GET_RESPONSE, body)
    ))


def mock_socket(datagrams):
    sock = Mock()
    sock.gettimeout.return_value = 3.0
    sock.recvfrom.side_effect = datagrams
    return sock


class TransportValidationTests(unittest.TestCase):
    def setUp(self):
        self.client = UdpSnmpClient()
        self.addr = ("198.51.100.1", 1161)
        self.community = "réseau-test"
        self.target = SnmpTarget(ip=self.addr[0], port=self.addr[1], community=self.community, retries=0)

    def test_v2c_ignores_wrong_peer_community_request_id_version_and_pdu_type(self):
        fake = response(self.community, b"ignored")
        datagrams = [
            (fake, ("198.51.100.2", 1161)),  # different agent
            (fake, ("198.51.100.1", 161)),   # wrong port; configured port is nonstandard
            (response("different-test-community", b"ignored"), self.addr),
            (response(self.community, b"ignored", req_id=41), self.addr),
            (response(self.community, b"ignored", version=0), self.addr),
            (codec.build_get_request(self.community, 42, [OID]), self.addr),
            (response(self.community), self.addr),
        ]
        sock = mock_socket(datagrams)
        with patch("infrastructure.snmp.client.secrets.randbelow", return_value=41):
            self.assertEqual(self.client._get(sock, self.addr, self.addr[0], self.target, [OID]), {OID: b"accepted"})
        self.assertEqual(sock.recvfrom.call_count, len(datagrams))
        self.assertEqual(sock.sendto.call_args.args[1], self.addr)
        self.assertEqual(sock.sendto.call_count, 1)
        self.assertEqual(sock.settimeout.call_args.args, (3.0,))

    def test_v2c_malformed_community_bytes_cannot_match_replacement_character(self):
        expected = "\ufffd"
        with self.assertRaises(codec.SnmpCodecError):
            codec.parse_response(response(b"\xff", b"ignored"))
        target = SnmpTarget(ip=self.addr[0], port=self.addr[1], community=expected, retries=0)
        sock = mock_socket([
            (response(b"\xff", b"ignored"), self.addr),
            (response(expected), self.addr),
        ])
        with patch("infrastructure.snmp.client.secrets.randbelow", return_value=41):
            self.assertEqual(self.client._get(sock, self.addr, self.addr[0], target, [OID]), {OID: b"accepted"})
        self.assertEqual(sock.recvfrom.call_count, 2)

    def test_v2c_mismatched_community_is_bounded_and_does_not_disclose_credentials(self):
        wrong = "invalid-community-fixture"
        sock = mock_socket([(response(wrong), self.addr)] * 64 + [(response(self.community), self.addr)])
        with patch("infrastructure.snmp.client.secrets.randbelow", return_value=41):
            with self.assertRaises(OperationFailed) as cm:
                self.client._get(sock, self.addr, self.addr[0], self.target, [OID])
        self.assertEqual(sock.recvfrom.call_count, 64)
        self.assertEqual(sock.sendto.call_count, 1)
        self.assertNotIn(self.community, str(cm.exception))
        self.assertNotIn(wrong, str(cm.exception))
        self.assertNotIn(wrong, str(cm.exception.__cause__))
        self.assertEqual(sock.settimeout.call_args.args, (3.0,))

    def test_v2c_ipv6_peer_matches_canonical_address_and_configured_port(self):
        pinned_ip = "2001:db8::1"
        addr = (pinned_ip, 2161, 0, 0)
        target = SnmpTarget(ip=pinned_ip, port=2161, community=self.community, retries=0)
        sock = mock_socket([
            (response(self.community, b"ignored"), ("2001:db8::1", 161, 0, 0)),
            (response(self.community), ("2001:0db8:0:0:0:0:0:1", 2161, 0, 0)),
        ])
        with patch("infrastructure.snmp.client.secrets.randbelow", return_value=41):
            self.assertEqual(self.client._get(sock, addr, pinned_ip, target, [OID]), {OID: b"accepted"})
        self.assertEqual(sock.recvfrom.call_count, 2)

    def test_v3_ignores_wrong_source_port_even_with_expected_message_id(self):
        def v3_response(msg_id):
            return codec.build_v3_request(
                codec.TAG_GET_RESPONSE, msg_id=msg_id, request_id=42, oids=(OID,),
                engine_id=b"fixture-engine", engine_boots=1, engine_time=2,
                sec_level="noAuthNoPriv", username="fixture",
            )
        packet = v3_response(17)
        sock = mock_socket([
            (packet, ("198.51.100.1", 161)),
            (v3_response(16), self.addr),
            (packet, self.addr),
        ])
        result = self.client._exchange_v3(sock, self.addr, self.addr[0], b"request-fixture", 17, 0)
        self.assertEqual(result.msg_id, 17)
        self.assertEqual(sock.recvfrom.call_count, 3)
        self.assertEqual(sock.sendto.call_count, 1)
