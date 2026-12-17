"""
Real MASQUE-over-HTTP/2 (TCP/TLS 1.3 + H2 Extended CONNECT cf-connect-ip) Engine.

Establishes an actual Cloudflare WARP MASQUE Connect-IP tunnel over TCP:443
using arbitrary custom SNI + mTLS ECDSA client authentication + SPKI SHA-256
server public-key pinning, then transmits real Layer-3 IPv4 ICMP Echo & UDP DNS
packets inside RFC 9297 DATAGRAM Capsules to prove end-to-end tunnel usability.
"""

from __future__ import annotations

import asyncio
import os
import statistics
import time
from dataclasses import dataclass, field
from typing import List, Optional

import h2.config
import h2.connection
import h2.events
import h2.settings

from .packets import (
    CAPSULE_TYPE_DATAGRAM,
    build_ipv4_icmp_echo,
    build_ipv4_udp_dns_query,
    decode_capsules,
    encode_capsule,
    parse_ipv4_icmp_reply,
    parse_ipv4_udp_dns_reply,
    unwrap_ip_from_datagram,
)
from .warp_api import (
    CF_CLIENT_VERSION,
    WarpMasqueAccount,
    build_mtls_ssl_context,
    verify_peer_cert_spki,
)


@dataclass
class TunnelTestResult:
    transport: str  # "h2" or "h3"
    endpoint: str
    port: int
    sni: str
    stage_reached: str  # "failed", "tls_ok", "connect_ok", "tunnel_verified"
    pin_verified: bool = False
    tls_rtt_ms: Optional[float] = None
    connect_rtt_ms: Optional[float] = None
    tunnel_rtt_avg_ms: Optional[float] = None
    tunnel_rtt_min_ms: Optional[float] = None
    tunnel_jitter_ms: Optional[float] = None
    packet_loss_pct: float = 100.0
    dns_verified: bool = False
    icmp_received: int = 0
    icmp_sent: int = 0
    connect_status: Optional[int] = None
    error: Optional[str] = None
    score: float = 0.0
    extra: dict = field(default_factory=dict)

    @property
    def is_working(self) -> bool:
        return self.stage_reached == "tunnel_verified" and self.packet_loss_pct < 100.0

    def compute_score(self) -> float:
        """Higher score = better candidate (0 to 100)."""
        if self.stage_reached == "failed":
            self.score = 0.0
            return 0.0
        if self.stage_reached == "tls_ok":
            self.score = 15.0 if self.pin_verified else 5.0
            return self.score
        if self.stage_reached == "connect_ok":
            self.score = 35.0
            return self.score

        # tunnel_verified: weight packet loss heavily, then RTT, DNS proof, and jitter
        loss_score = max(0.0, 50.0 * (1.0 - self.packet_loss_pct / 100.0))
        rtt = self.tunnel_rtt_avg_ms if self.tunnel_rtt_avg_ms is not None else 500.0
        rtt_score = max(0.0, 30.0 - (rtt / 15.0))
        dns_bonus = 12.0 if self.dns_verified else 0.0
        jitter = self.tunnel_jitter_ms or 0.0
        jitter_score = max(0.0, 8.0 - (jitter / 10.0))
        self.score = round(min(100.0, loss_score + rtt_score + dns_bonus + jitter_score), 2)
        return self.score


class H2MasqueTunnel:
    """
    Live persistent MASQUE-over-HTTP/2 Connect-IP session.
    Can be used both for deep SNI verification and as a real kept-alive tunnel.
    """

    def __init__(
        self,
        account: WarpMasqueAccount,
        endpoint: str,
        port: int,
        sni: str,
        verify_pin: bool = True,
        capsule_include_context_id: bool = False,
        connect_timeout: float = 5.0,
    ):
        self.account = account
        self.endpoint = endpoint
        self.port = port
        self.sni = sni
        self.verify_pin = verify_pin
        self.capsule_include_context_id = capsule_include_context_id
        self.connect_timeout = connect_timeout

        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.h2_conn: Optional[h2.connection.H2Connection] = None
        self.stream_id: Optional[int] = None
        self._rx_capsule_buf = bytearray()
        self._tmp_files: List[str] = []

        self.tls_rtt_ms: Optional[float] = None
        self.connect_rtt_ms: Optional[float] = None
        self.connect_status: Optional[int] = None
        self.pin_verified: bool = False

    async def connect(self) -> None:
        """Open TLS 1.3 + mTLS + HTTP/2 Extended CONNECT (`cf-connect-ip`) tunnel."""
        ssl_ctx, cert_path, key_path = build_mtls_ssl_context(self.account, alpn_protocols=["h2"])
        self._tmp_files = [cert_path, key_path]

        t0 = time.perf_counter()
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=self.endpoint,
                port=self.port,
                ssl=ssl_ctx,
                server_hostname=self.sni,
            ),
            timeout=self.connect_timeout,
        )
        self.tls_rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # Verify server SPKI SHA-256 pin (prevents DPI MITM false positives!)
        ssl_obj = self.writer.get_extra_info("ssl_object")
        peer_der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
        if not peer_der:
            raise ConnectionError("Server did not present a TLS certificate")

        if self.account.endpoint_pub_key_pem:
            expected_pin = self.account.get_endpoint_spki_sha256()
            self.pin_verified = verify_peer_cert_spki(peer_der, expected_pin)
            if self.verify_pin and not self.pin_verified:
                raise ConnectionError("SPKI pin mismatch (possible DPI MITM / non-WARP endpoint)")
        else:
            self.pin_verified = False

        # Initialize HTTP/2 connection
        cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        self.h2_conn = h2.connection.H2Connection(config=cfg)
        self.h2_conn.initiate_connection()
        # Advertise Extended CONNECT support (RFC 8441)
        self.h2_conn.update_settings({h2.settings.SettingCodes.ENABLE_CONNECT_PROTOCOL: 1})
        self._flush()

        # Perform Cloudflare WARP MASQUE CONNECT-IP handshake
        t1 = time.perf_counter()
        self.stream_id = self.h2_conn.get_next_available_stream_id()
        headers = [
            (":method", "CONNECT"),
            (":protocol", "cf-connect-ip"),
            (":scheme", "https"),
            (":authority", "cloudflareaccess.com"),
            (":path", "/"),
            ("capsule-protocol", "?1"),
            ("cf-connect-proto", "cf-connect-ip"),
            ("pq-enabled", "false"),
            ("cf-client-version", CF_CLIENT_VERSION),
            ("user-agent", ""),
        ]
        self.h2_conn.send_headers(self.stream_id, headers, end_stream=False)
        self._flush()

        # Wait for 200 OK response headers on stream_id
        deadline = time.perf_counter() + self.connect_timeout
        while self.connect_status is None:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                raise asyncio.TimeoutError("Timed out waiting for MASQUE CONNECT response")
            chunk = await asyncio.wait_for(self.reader.read(65535), timeout=rem)
            if not chunk:
                raise ConnectionError("EOF before MASQUE CONNECT response")
            events = self.h2_conn.receive_data(chunk)
            for ev in events:
                if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == self.stream_id:
                    hdr_map = {k.lower(): v for k, v in ev.headers}
                    self.connect_status = int(hdr_map.get(":status", "0"))
                elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == self.stream_id:
                    self._rx_capsule_buf.extend(ev.data)
                    self.h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamReset) and ev.stream_id == self.stream_id:
                    raise ConnectionError(f"HTTP/2 stream reset by peer (code={ev.error_code})")
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    raise ConnectionError(f"HTTP/2 GOAWAY (code={ev.error_code})")
            self._flush()

        self.connect_rtt_ms = round((time.perf_counter() - t1) * 1000.0, 2)
        if not (200 <= self.connect_status < 300):
            raise ConnectionError(f"MASQUE CONNECT rejected with HTTP {self.connect_status}")

    def _flush(self) -> None:
        if self.h2_conn and self.writer:
            out = self.h2_conn.data_to_send()
            if out:
                self.writer.write(out)

    async def send_ip_packet(self, ip_packet: bytes) -> None:
        """Encapsulate a raw IPv4/IPv6 packet in an RFC 9297 DATAGRAM Capsule and transmit."""
        if not self.h2_conn or self.stream_id is None or not self.writer:
            raise RuntimeError("Tunnel not connected")
        capsule = encode_capsule(
            ip_packet,
            capsule_type=CAPSULE_TYPE_DATAGRAM,
            include_context_id=self.capsule_include_context_id,
        )
        self.h2_conn.send_data(self.stream_id, capsule, end_stream=False)
        self._flush()
        await self.writer.drain()

    async def recv_ip_packets(self, timeout: float = 1.5) -> List[bytes]:
        """Read available DATA frames from the MASQUE stream and extract raw IP packets."""
        if not self.reader or not self.h2_conn or self.stream_id is None:
            return []
        packets: List[bytes] = []

        # Drain any already buffered capsules first
        if self._rx_capsule_buf:
            caps, rem = decode_capsules(bytes(self._rx_capsule_buf))
            self._rx_capsule_buf = bytearray(rem)
            for ctype, payload in caps:
                if ctype == CAPSULE_TYPE_DATAGRAM:
                    ip_pkt = unwrap_ip_from_datagram(payload)
                    if ip_pkt:
                        packets.append(ip_pkt)
            if packets:
                return packets

        chunk = await asyncio.wait_for(self.reader.read(65535), timeout=timeout)
        if not chunk:
            raise EOFError("MASQUE H2 stream closed")
        events = self.h2_conn.receive_data(chunk)
        for ev in events:
            if isinstance(ev, h2.events.DataReceived) and ev.stream_id == self.stream_id:
                self._rx_capsule_buf.extend(ev.data)
                self.h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, h2.events.StreamReset) and ev.stream_id == self.stream_id:
                raise ConnectionError(f"Tunnel stream reset (code={ev.error_code})")
            elif isinstance(ev, h2.events.ConnectionTerminated):
                raise ConnectionError(f"Tunnel GOAWAY (code={ev.error_code})")
        self._flush()

        caps, rem = decode_capsules(bytes(self._rx_capsule_buf))
        self._rx_capsule_buf = bytearray(rem)
        for ctype, payload in caps:
            if ctype == CAPSULE_TYPE_DATAGRAM:
                ip_pkt = unwrap_ip_from_datagram(payload)
                if ip_pkt:
                    packets.append(ip_pkt)
        return packets

    async def close(self) -> None:
        try:
            if self.h2_conn and self.writer:
                self.h2_conn.close_connection()
                self._flush()
        except Exception:
            pass
        if self.writer:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
        for path in self._tmp_files:
            try:
                os.unlink(path)
            except OSError:
                pass
        self._tmp_files = []


async def test_h2_masque_sni(
    account: WarpMasqueAccount,
    endpoint: str,
    port: int,
    sni: str,
    icmp_count: int = 3,
    verify_dns: bool = True,
    verify_pin: bool = True,
    timeout: float = 5.0,
) -> TunnelTestResult:
    """
    Run the full 3-stage real MASQUE-over-HTTP/2 verification for `(endpoint, port, sni)`:
      Stage 1: TLS 1.3 + custom SNI + mTLS + SPKI pin verification
      Stage 2: HTTP/2 Extended CONNECT (`cf-connect-ip`) -> 200 OK
      Stage 3: Real in-tunnel IPv4 ICMP Echo (to 1.1.1.1) + UDP DNS query (to 1.1.1.1:53)
    """
    res = TunnelTestResult(
        transport="h2",
        endpoint=endpoint,
        port=port,
        sni=sni,
        stage_reached="failed",
        icmp_sent=icmp_count,
    )
    tunnel = H2MasqueTunnel(
        account=account,
        endpoint=endpoint,
        port=port,
        sni=sni,
        verify_pin=verify_pin,
        connect_timeout=timeout,
    )
    try:
        await tunnel.connect()
        res.tls_rtt_ms = tunnel.tls_rtt_ms
        res.connect_rtt_ms = tunnel.connect_rtt_ms
        res.connect_status = tunnel.connect_status
        res.pin_verified = tunnel.pin_verified
        res.stage_reached = "connect_ok"

        src_ip = account.ipv4 or "172.16.0.2"
        ident = int.from_bytes(os.urandom(2), "big")
        rtts: List[float] = []

        # Stage 3A: Real ICMP Echo inside the MASQUE tunnel
        for seq in range(1, icmp_count + 1):
            pkt = build_ipv4_icmp_echo(src_ip=src_ip, dst_ip="1.1.1.1", ident=ident, seq=seq)
            t_send = time.perf_counter()
            await tunnel.send_ip_packet(pkt)
            deadline = t_send + min(2.5, timeout)
            got_reply = False
            while time.perf_counter() < deadline:
                try:
                    incoming = await tunnel.recv_ip_packets(timeout=max(0.1, deadline - time.perf_counter()))
                except asyncio.TimeoutError:
                    break
                for ip_pkt in incoming:
                    rep = parse_ipv4_icmp_reply(ip_pkt, expected_ident=ident)
                    if rep and rep.seq == seq:
                        rtts.append((time.perf_counter() - t_send) * 1000.0)
                        got_reply = True
                        break
                if got_reply:
                    break

        res.icmp_received = len(rtts)
        res.packet_loss_pct = round(((icmp_count - len(rtts)) / max(1, icmp_count)) * 100.0, 1)
        if rtts:
            res.tunnel_rtt_avg_ms = round(statistics.mean(rtts), 2)
            res.tunnel_rtt_min_ms = round(min(rtts), 2)
            res.tunnel_jitter_ms = round(statistics.pstdev(rtts), 2) if len(rtts) > 1 else 0.0
            res.stage_reached = "tunnel_verified"

        # Stage 3B: Real UDP DNS Query inside the MASQUE tunnel (proves L4 UDP forwarding!)
        if verify_dns:
            txid, dns_pkt = build_ipv4_udp_dns_query(src_ip=src_ip, dst_ip="1.1.1.1", domain="cloudflare.com")
            await tunnel.send_ip_packet(dns_pkt)
            deadline = time.perf_counter() + min(2.5, timeout)
            while time.perf_counter() < deadline:
                try:
                    incoming = await tunnel.recv_ip_packets(timeout=max(0.1, deadline - time.perf_counter()))
                except asyncio.TimeoutError:
                    break
                for ip_pkt in incoming:
                    drep = parse_ipv4_udp_dns_reply(ip_pkt, expected_txid=txid)
                    if drep and drep.rcode == 0 and drep.answer_count > 0:
                        res.dns_verified = True
                        res.stage_reached = "tunnel_verified"
                        break
                if res.dns_verified:
                    break

    except Exception as exc:
        if tunnel.tls_rtt_ms is not None and res.stage_reached == "failed":
            res.tls_rtt_ms = tunnel.tls_rtt_ms
            res.pin_verified = tunnel.pin_verified
            res.stage_reached = "tls_ok"
        res.error = str(exc)
    finally:
        await tunnel.close()

    res.compute_score()
    return res
