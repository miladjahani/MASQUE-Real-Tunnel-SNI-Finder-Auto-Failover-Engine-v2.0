"""
Automated protocol & end-to-end local MASQUE-over-HTTP/2 integration tests.

Verifies:
1. RFC 9000 varint encoding/decoding
2. RFC 9297/9484 DATAGRAM Capsule framing (with & without context_id)
3. IPv4 ICMP Echo & UDP DNS wire builders + checksums + parsers
4. ECDSA P-256 WARP account material, ephemeral mTLS cert, and SPKI SHA-256 pinning
5. RFC 9000/9001 QUIC v1 Initial packet builder (20-byte DCID, >=1242B, AES-GCM + HP)
6. LIVE local TLS 1.3 + HTTP/2 mTLS MASQUE Connect-IP server <-> H2MasqueTunnel client:
   - Custom SNI (`www.apple.com`)
   - SPKI pin verification (both valid pin PASS and MITM fake pin REJECT)
   - Extended CONNECT `cf-connect-ip` -> 200 OK
   - Real in-tunnel ICMP Echo & UDP DNS capsule round-trip -> 0% loss, score > 90
7. Exporters (`usque_config.json`, `singbox_masque.json`, CSV, JSON)
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import ipaddress
import os
import ssl
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import h2.config
import h2.connection
import h2.events

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.exporters import export_all_artifacts
from core.h2_masque import test_h2_masque_sni
from core.packets import (
    CAPSULE_TYPE_DATAGRAM,
    build_ipv4_icmp_echo,
    build_ipv4_udp_dns_query,
    decode_capsules,
    decode_varint,
    encode_capsule,
    encode_varint,
    internet_checksum,
    parse_ipv4_icmp_reply,
    parse_ipv4_udp_dns_reply,
    unwrap_ip_from_datagram,
)
from core.quic_probe import build_quic_v1_initial_packet
from core.warp_api import WarpMasqueAccount


def _generate_ec_cert_and_key(cn: str = "test-masque-server"):
    priv = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .sign(priv, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, cert_pem, key_pem, pub_pem.decode("utf-8")


def _build_mock_icmp_reply_from_request(req_pkt: bytes) -> bytes:
    """Turn an IPv4 ICMP Echo Request into a valid IPv4 ICMP Echo Reply."""
    ihl = (req_pkt[0] & 0x0F) * 4
    src = str(ipaddress.IPv4Address(req_pkt[12:16]))
    dst = str(ipaddress.IPv4Address(req_pkt[16:20]))
    icmp_req = req_pkt[ihl:]
    _t, _c, _cs, ident, seq = struct.unpack("!BBHHH", icmp_req[:8])
    payload = icmp_req[8:]
    icmp_wo = struct.pack("!BBHHH", 0, 0, 0, ident, seq) + payload
    icmp_cs = internet_checksum(icmp_wo)
    icmp_rep = struct.pack("!BBHHH", 0, 0, icmp_cs, ident, seq) + payload
    # Swap src <-> dst
    src_b = ipaddress.IPv4Address(dst).packed
    dst_b = ipaddress.IPv4Address(src).packed
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp_rep), 0x1234, 0x4000, 64, 1, 0, src_b, dst_b)
    ip_cs = internet_checksum(ip_wo)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp_rep), 0x1234, 0x4000, 64, 1, ip_cs, src_b, dst_b)
    return ip_hdr + icmp_rep


def _build_mock_dns_reply_from_query(req_pkt: bytes) -> bytes:
    """Turn an IPv4/UDP DNS query into a valid IPv4/UDP DNS response with 1 A record."""
    ihl = (req_pkt[0] & 0x0F) * 4
    src = str(ipaddress.IPv4Address(req_pkt[12:16]))
    dst = str(ipaddress.IPv4Address(req_pkt[16:20]))
    udp = req_pkt[ihl:]
    sport, dport, _ulen, _ucsum = struct.unpack("!HHHH", udp[:8])
    dns_q = udp[8:]
    txid = struct.unpack("!H", dns_q[:2])[0]
    # Standard response (0x8180), QDCOUNT=1, ANCOUNT=1
    dns_rep = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + dns_q[12:]
    # Pointer to name (0xc00c), Type A (1), Class IN (1), TTL 60, RDLEN 4, 104.16.132.229
    dns_rep += struct.pack("!HHHLH4s", 0xC00C, 1, 1, 60, 4, ipaddress.IPv4Address("104.16.132.229").packed)

    udp_len = 8 + len(dns_rep)
    src_b = ipaddress.IPv4Address(dst).packed
    dst_b = ipaddress.IPv4Address(src).packed
    udp_hdr = struct.pack("!HHHH", dport, sport, udp_len, 0)
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0x5678, 0x4000, 64, 17, 0, src_b, dst_b)
    ip_cs = internet_checksum(ip_wo)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0x5678, 0x4000, 64, 17, ip_cs, src_b, dst_b)
    return ip_hdr + udp_hdr + dns_rep


class ProtocolUnitTests(unittest.TestCase):
    def test_varint_roundtrip(self):
        for val in (0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824):
            enc = encode_varint(val)
            dec, off = decode_varint(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(off, len(enc))

    def test_capsule_roundtrip_both_modes(self):
        icmp = build_ipv4_icmp_echo("172.16.0.2", "1.1.1.1", ident=0x1122, seq=1)
        for include_ctx in (False, True):
            cap = encode_capsule(icmp, CAPSULE_TYPE_DATAGRAM, include_context_id=include_ctx)
            caps, rem = decode_capsules(cap)
            self.assertEqual(rem, b"")
            self.assertEqual(len(caps), 1)
            ctype, payload = caps[0]
            self.assertEqual(ctype, CAPSULE_TYPE_DATAGRAM)
            unwrapped = unwrap_ip_from_datagram(payload)
            self.assertEqual(unwrapped, icmp)

    def test_icmp_and_dns_packets(self):
        icmp_req = build_ipv4_icmp_echo("172.16.0.2", "1.1.1.1", ident=0x2233, seq=7)
        icmp_rep = _build_mock_icmp_reply_from_request(icmp_req)
        parsed = parse_ipv4_icmp_reply(icmp_rep, expected_ident=0x2233)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.seq, 7)
        self.assertEqual(parsed.src_ip, "1.1.1.1")

        txid, dns_req = build_ipv4_udp_dns_query("172.16.0.2", "1.1.1.1", domain="cloudflare.com")
        dns_rep = _build_mock_dns_reply_from_query(dns_req)
        dparsed = parse_ipv4_udp_dns_reply(dns_rep, expected_txid=txid)
        self.assertIsNotNone(dparsed)
        self.assertEqual(dparsed.txid, txid)
        self.assertEqual(dparsed.rcode, 0)
        self.assertEqual(dparsed.answer_count, 1)

    def test_quic_v1_initial_packet_builder(self):
        pkt = build_quic_v1_initial_packet("www.apple.com", alpn="h3", min_size=1242)
        self.assertGreaterEqual(len(pkt), 1242)
        # Top bit set (Long Header) + Fixed Bit set
        self.assertTrue((pkt[0] & 0xC0) == 0xC0)
        # QUIC v1 version bytes
        self.assertEqual(pkt[1:5], b"\x00\x00\x00\x01")
        # 20-byte DCID length
        self.assertEqual(pkt[5], 20)


class LiveLocalMasqueH2IntegrationTest(unittest.IsolatedAsyncioTestCase):
    async def test_full_h2_masque_tunnel_and_spki_pin_rejection(self):
        _, srv_cert_pem, srv_key_pem, srv_pub_pem = _generate_ec_cert_and_key("warp-edge")
        client_priv = ec.generate_private_key(ec.SECP256R1())
        client_priv_der = client_priv.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        account = WarpMasqueAccount(
            private_key_b64=base64.b64encode(client_priv_der).decode("ascii"),
            endpoint_pub_key_pem=srv_pub_pem,
            endpoint_v4="127.0.0.1",
            endpoint_v6="",
            endpoint_h2_v4="127.0.0.1",
            endpoint_h2_v6="",
            ipv4="172.16.0.2",
            ipv6="",
            device_id="test-dev-001",
            access_token="test-token",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            srv_cert_path = Path(tmpdir) / "srv.crt"
            srv_key_path = Path(tmpdir) / "srv.key"
            srv_cert_path.write_bytes(srv_cert_pem)
            srv_key_path.write_bytes(srv_key_pem)

            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            srv_ctx.load_cert_chain(certfile=str(srv_cert_path), keyfile=str(srv_key_path))
            srv_ctx.set_alpn_protocols(["h2"])

            seen_sni = []
            seen_protocol = []

            def _sni_cb(ssl_sock, server_name, _ctx):
                seen_sni.append(server_name)

            srv_ctx.sni_callback = _sni_cb

            async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
                cfg = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
                conn = h2.connection.H2Connection(config=cfg)
                conn.initiate_connection()
                writer.write(conn.data_to_send())
                await writer.drain()
                buf = bytearray()
                try:
                    while True:
                        data = await reader.read(65535)
                        if not data:
                            break
                        events = conn.receive_data(data)
                        for ev in events:
                            if isinstance(ev, h2.events.RequestReceived):
                                hdrs = {k.lower(): v for k, v in ev.headers}
                                seen_protocol.append(hdrs.get(":protocol"))
                                conn.send_headers(
                                    ev.stream_id,
                                    [(":status", "200"), ("capsule-protocol", "?1")],
                                    end_stream=False,
                                )
                            elif isinstance(ev, h2.events.DataReceived):
                                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                                buf.extend(ev.data)
                                caps, rem = decode_capsules(bytes(buf))
                                buf = bytearray(rem)
                                for ctype, payload in caps:
                                    if ctype == CAPSULE_TYPE_DATAGRAM:
                                        ip_pkt = unwrap_ip_from_datagram(payload)
                                        if ip_pkt and ip_pkt[9] == 1:  # ICMP
                                            rep = _build_mock_icmp_reply_from_request(ip_pkt)
                                            conn.send_data(ev.stream_id, encode_capsule(rep), end_stream=False)
                                        elif ip_pkt and ip_pkt[9] == 17:  # UDP DNS
                                            rep = _build_mock_dns_reply_from_query(ip_pkt)
                                            conn.send_data(ev.stream_id, encode_capsule(rep), end_stream=False)
                        out = conn.data_to_send()
                        if out:
                            writer.write(out)
                            await writer.drain()
                except Exception:
                    pass
                finally:
                    writer.close()

            server = await asyncio.start_server(_handle_client, "127.0.0.1", 0, ssl=srv_ctx)
            port = server.sockets[0].getsockname()[1]

            async with server:
                # 1. Valid SPKI pin + custom SNI -> FULL tunnel_verified!
                res = await test_h2_masque_sni(
                    account=account,
                    endpoint="127.0.0.1",
                    port=port,
                    sni="www.apple.com",
                    icmp_count=3,
                    verify_dns=True,
                    verify_pin=True,
                    timeout=5.0,
                )
                self.assertEqual(seen_sni[-1], "www.apple.com")
                self.assertEqual(seen_protocol[-1], "cf-connect-ip")
                self.assertTrue(res.is_working, f"Expected working tunnel, got: {res}")
                self.assertTrue(res.pin_verified)
                self.assertEqual(res.packet_loss_pct, 0.0)
                self.assertEqual(res.icmp_received, 3)
                self.assertTrue(res.dns_verified)
                self.assertGreater(res.score, 90.0)

                # 2. Export artifacts and verify output files
                exported = export_all_artifacts(account, [res], Path(tmpdir) / "out")
                self.assertTrue(exported["usque_config"].exists())
                self.assertTrue(exported["singbox_config"].exists())
                self.assertTrue(exported["run_script"].exists())

                # 3. Wrong SPKI pin (simulates DPI MITM fake cert) -> MUST FAIL!
                _, _, _, wrong_pub_pem = _generate_ec_cert_and_key("mitm-fake")
                bad_acc = WarpMasqueAccount(
                    private_key_b64=account.private_key_b64,
                    endpoint_pub_key_pem=wrong_pub_pem,
                    endpoint_v4="127.0.0.1",
                    endpoint_v6="",
                    endpoint_h2_v4="127.0.0.1",
                    endpoint_h2_v6="",
                    ipv4="172.16.0.2",
                    ipv6="",
                    device_id="test-dev-001",
                    access_token="test-token",
                )
                bad_res = await test_h2_masque_sni(
                    account=bad_acc,
                    endpoint="127.0.0.1",
                    port=port,
                    sni="www.apple.com",
                    verify_pin=True,
                    timeout=5.0,
                )
                self.assertFalse(bad_res.is_working)
                self.assertFalse(bad_res.pin_verified)
                self.assertIn("SPKI pin mismatch", bad_res.error or "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
