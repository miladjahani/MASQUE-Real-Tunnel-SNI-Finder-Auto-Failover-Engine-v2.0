"""
Real MASQUE-over-HTTP/3 (QUIC UDP/443 + H3 Extended CONNECT cf-connect-ip) Engine.

Uses `aioquic` when available for full QUIC + mTLS + HTTP/3 DATAGRAM Connect-IP
tunnel verification. When `aioquic` is not installed (e.g., lightweight Termux
builds without C compiler), falls back transparently to our pure-Python RFC 9000
QUIC v1 Initial SNI probe (`core/quic_probe.py`) and reports the capability cleanly.
"""

from __future__ import annotations

import asyncio
import os
import statistics
import time
from typing import List, Optional

from .h2_masque import TunnelTestResult
from .packets import (
    build_ipv4_icmp_echo,
    build_ipv4_udp_dns_query,
    parse_ipv4_icmp_reply,
    parse_ipv4_udp_dns_reply,
    unwrap_ip_from_datagram,
)
from .quic_probe import probe_quic_initial
from .warp_api import CF_CLIENT_VERSION, WarpMasqueAccount, build_mtls_ssl_context

try:
    from aioquic.asyncio.client import connect as quic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DatagramReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import QuicEvent

    HAS_AIOQUIC = True
except ImportError:
    HAS_AIOQUIC = False


if HAS_AIOQUIC:

    class _H3MasqueProtocol(QuicConnectionProtocol):
        """aioquic protocol handler for Cloudflare WARP MASQUE Connect-IP over HTTP/3."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.h3 = H3Connection(self._quic, enable_datagrams=True)
            self.response_future: asyncio.Future[int] = asyncio.get_running_loop().create_future()
            self.datagram_queue: asyncio.Queue[bytes] = asyncio.Queue()
            self.stream_id: Optional[int] = None

        def quic_event_received(self, event: QuicEvent) -> None:
            for h3_event in self.h3.handle_event(event):
                if isinstance(h3_event, HeadersReceived):
                    if self.stream_id is None or h3_event.stream_id == self.stream_id:
                        hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in h3_event.headers}
                        status = int(hdrs.get(":status", "0"))
                        if not self.response_future.done():
                            self.response_future.set_result(status)
                elif isinstance(h3_event, DatagramReceived):
                    self.datagram_queue.put_nowait(h3_event.data)

        def open_connect_ip(self) -> int:
            self.stream_id = self._quic.get_next_available_stream_id()
            headers = [
                (b":method", b"CONNECT"),
                (b":protocol", b"cf-connect-ip"),
                (b":scheme", b"https"),
                (b":authority", b"cloudflareaccess.com"),
                (b":path", b"/"),
                (b"capsule-protocol", b"?1"),
                (b"cf-connect-proto", b"cf-connect-ip"),
                (b"pq-enabled", b"false"),
                (b"cf-client-version", CF_CLIENT_VERSION.encode("ascii")),
                (b"user-agent", b""),
            ]
            self.h3.send_headers(self.stream_id, headers, end_stream=False)
            self.transmit()
            return self.stream_id

        def send_ip_datagram(self, ip_packet: bytes) -> None:
            if self.stream_id is None:
                raise RuntimeError("H3 CONNECT-IP stream not open")
            # RFC 9484 QUIC DATAGRAM framing: 1-byte context_id=0x00 + raw IP packet
            self.h3.send_datagram(self.stream_id, b"\x00" + ip_packet)
            self.transmit()


async def test_h3_masque_sni(
    account: WarpMasqueAccount,
    endpoint: str,
    port: int,
    sni: str,
    icmp_count: int = 3,
    verify_dns: bool = True,
    timeout: float = 5.0,
) -> TunnelTestResult:
    """
    Run full MASQUE-over-HTTP/3 (QUIC/UDP) verification for `(endpoint, port, sni)`.
    If `aioquic` is not installed, runs our zero-dependency QUIC v1 Initial SNI probe.
    """
    res = TunnelTestResult(
        transport="h3",
        endpoint=endpoint,
        port=port,
        sni=sni,
        stage_reached="failed",
        icmp_sent=icmp_count,
    )

    if not HAS_AIOQUIC:
        probe = await probe_quic_initial(endpoint, port, sni, timeout=timeout)
        if probe.ok:
            res.stage_reached = "tls_ok"
            res.tls_rtt_ms = probe.rtt_ms
            res.extra["note"] = "aioquic not installed; QUIC Initial SNI passed (install aioquic for full H3 datagram proof)"
        else:
            res.error = probe.error
        res.compute_score()
        return res

    _, cert_path, key_path = build_mtls_ssl_context(account, alpn_protocols=["h3"])
    try:
        cfg = QuicConfiguration(
            is_client=True,
            alpn_protocols=H3_ALPN,
            server_name=sni,
            max_datagram_frame_size=65536,
            connection_id_length=20,  # Mandatory for Cloudflare WARP MASQUE backend
            verify_mode=0,  # Custom SNI spoofing; Cloudflare authenticates via mTLS key
        )
        cfg.load_cert_chain(certfile=cert_path, keyfile=key_path)

        t0 = time.perf_counter()
        async with quic_connect(
            endpoint,
            port,
            configuration=cfg,
            create_protocol=_H3MasqueProtocol,
        ) as proto:
            res.tls_rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            res.stage_reached = "tls_ok"

            t1 = time.perf_counter()
            proto.open_connect_ip()
            status = await asyncio.wait_for(proto.response_future, timeout=timeout)
            res.connect_rtt_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            res.connect_status = status

            if not (200 <= status < 300):
                res.error = f"H3 MASQUE CONNECT rejected with HTTP {status}"
                res.compute_score()
                return res

            res.stage_reached = "connect_ok"
            src_ip = account.ipv4 or "172.16.0.2"
            ident = int.from_bytes(os.urandom(2), "big")
            rtts: List[float] = []

            # Stage 3A: Real ICMP Echo over QUIC DATAGRAM
            for seq in range(1, icmp_count + 1):
                pkt = build_ipv4_icmp_echo(src_ip=src_ip, dst_ip="1.1.1.1", ident=ident, seq=seq)
                t_send = time.perf_counter()
                proto.send_ip_datagram(pkt)
                deadline = t_send + min(2.5, timeout)
                while time.perf_counter() < deadline:
                    try:
                        raw_dgram = await asyncio.wait_for(
                            proto.datagram_queue.get(),
                            timeout=max(0.1, deadline - time.perf_counter()),
                        )
                    except asyncio.TimeoutError:
                        break
                    ip_pkt = unwrap_ip_from_datagram(raw_dgram)
                    if not ip_pkt:
                        continue
                    rep = parse_ipv4_icmp_reply(ip_pkt, expected_ident=ident)
                    if rep and rep.seq == seq:
                        rtts.append((time.perf_counter() - t_send) * 1000.0)
                        break

            res.icmp_received = len(rtts)
            res.packet_loss_pct = round(((icmp_count - len(rtts)) / max(1, icmp_count)) * 100.0, 1)
            if rtts:
                res.tunnel_rtt_avg_ms = round(statistics.mean(rtts), 2)
                res.tunnel_rtt_min_ms = round(min(rtts), 2)
                res.tunnel_jitter_ms = round(statistics.pstdev(rtts), 2) if len(rtts) > 1 else 0.0
                res.stage_reached = "tunnel_verified"

            # Stage 3B: Real UDP DNS over QUIC DATAGRAM
            if verify_dns:
                txid, dns_pkt = build_ipv4_udp_dns_query(src_ip=src_ip, dst_ip="1.1.1.1", domain="cloudflare.com")
                proto.send_ip_datagram(dns_pkt)
                deadline = time.perf_counter() + min(2.5, timeout)
                while time.perf_counter() < deadline:
                    try:
                        raw_dgram = await asyncio.wait_for(
                            proto.datagram_queue.get(),
                            timeout=max(0.1, deadline - time.perf_counter()),
                        )
                    except asyncio.TimeoutError:
                        break
                    ip_pkt = unwrap_ip_from_datagram(raw_dgram)
                    if not ip_pkt:
                        continue
                    drep = parse_ipv4_udp_dns_reply(ip_pkt, expected_txid=txid)
                    if drep and drep.rcode == 0 and drep.answer_count > 0:
                        res.dns_verified = True
                        res.stage_reached = "tunnel_verified"
                        break
    except Exception as exc:
        res.error = str(exc)
    finally:
        for path in (cert_path, key_path):
            try:
                os.unlink(path)
            except OSError:
                pass

    res.compute_score()
    return res
