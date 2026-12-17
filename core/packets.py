"""
Low-level RFC 9000 / RFC 9297 / RFC 9484 packet builders and parsers.

Provides real Layer-3 IPv4 packets (ICMP Echo & UDP DNS) encapsulated inside
MASQUE Connect-IP Capsules and QUIC Datagrams so the scanner proves actual
end-to-end packet flow through the live tunnel rather than just TLS handshakes.
"""

from __future__ import annotations

import ipaddress
import os
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple


# ---------------------------------------------------------------------------
# RFC 9000 Section 16: Variable-Length Integer Encoding (QUIC / H3 / Capsules)
# ---------------------------------------------------------------------------

def encode_varint(value: int) -> bytes:
    """Encode an unsigned integer using RFC 9000 variable-length encoding."""
    if value < 0:
        raise ValueError("Varint must be non-negative")
    if value < (1 << 6):
        return struct.pack("!B", value)
    if value < (1 << 14):
        return struct.pack("!H", value | 0x4000)
    if value < (1 << 30):
        return struct.pack("!I", value | 0x80000000)
    if value < (1 << 62):
        return struct.pack("!Q", value | 0xC000000000000000)
    raise ValueError(f"Varint overflow: {value}")


def decode_varint(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """
    Decode an RFC 9000 varint starting at `offset`.
    Returns `(value, new_offset)`. Raises `ValueError` if truncated.
    """
    if offset >= len(data):
        raise ValueError("Truncated varint")
    first = data[offset]
    prefix = first >> 6
    length = 1 << prefix
    if offset + length > len(data):
        raise ValueError("Incomplete varint")
    raw = bytearray(data[offset : offset + length])
    raw[0] &= 0x3F
    return int.from_bytes(raw, "big"), offset + length


# ---------------------------------------------------------------------------
# RFC 9297 / RFC 9484: HTTP Datagram Capsules
# ---------------------------------------------------------------------------

CAPSULE_TYPE_DATAGRAM = 0x00


def encode_capsule(
    ip_packet: bytes,
    capsule_type: int = CAPSULE_TYPE_DATAGRAM,
    include_context_id: bool = False,
    context_id: int = 0,
) -> bytes:
    """
    Encode a raw IP packet into an RFC 9297 DATAGRAM Capsule.

    Note: Cloudflare WARP MASQUE over HTTP/2 uses `capsule_include_context_id=False`
    (raw IP packet directly in DATAGRAM capsule payload), whereas standard RFC 9484
    prefixes the payload with varint `context_id` (0x00). Both modes are supported.
    """
    body = (encode_varint(context_id) + ip_packet) if include_context_id else ip_packet
    return encode_varint(capsule_type) + encode_varint(len(body)) + body


def decode_capsules(buffer: bytes) -> Tuple[List[Tuple[int, bytes]], bytes]:
    """
    Parse all complete RFC 9297 capsules from `buffer`.
    Returns `(list_of_(capsule_type, payload), remaining_bytes)`.
    """
    capsules: List[Tuple[int, bytes]] = []
    offset = 0
    total = len(buffer)
    while offset < total:
        start = offset
        try:
            ctype, offset = decode_varint(buffer, offset)
            clen, offset = decode_varint(buffer, offset)
        except ValueError:
            return capsules, buffer[start:]
        if offset + clen > total:
            return capsules, buffer[start:]
        payload = buffer[offset : offset + clen]
        offset += clen
        capsules.append((ctype, payload))
    return capsules, b""


def unwrap_ip_from_datagram(payload: bytes) -> Optional[bytes]:
    """
    Extract an IPv4 (0x4x) or IPv6 (0x6x) packet from a MASQUE datagram payload.
    Handles both Cloudflare's no-context-id mode and standard RFC 9484 context_id=0.
    """
    if not payload:
        return None
    version = payload[0] >> 4
    if version in (4, 6) and len(payload) >= 20:
        return payload
    # Standard RFC 9484 context_id varint prefix (usually 0x00)
    try:
        ctx_id, off = decode_varint(payload, 0)
        if ctx_id == 0 and off < len(payload):
            inner = payload[off:]
            if (inner[0] >> 4) in (4, 6) and len(inner) >= 20:
                return inner
    except ValueError:
        pass
    return None


# ---------------------------------------------------------------------------
# Internet Checksum (RFC 1071)
# ---------------------------------------------------------------------------

def internet_checksum(data: bytes) -> int:
    """Compute standard 16-bit one's complement Internet checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# ---------------------------------------------------------------------------
# IPv4 Header & ICMP Echo Request / Reply
# ---------------------------------------------------------------------------

def _build_ipv4_header(
    src_ip: str, dst_ip: str, proto: int, payload_len: int, ident: int = 0
) -> bytes:
    src_bytes = ipaddress.IPv4Address(src_ip).packed
    dst_bytes = ipaddress.IPv4Address(dst_ip).packed
    ver_ihl = 0x45
    tos = 0
    total_len = 20 + payload_len
    flags_frag = 0x4000  # Don't Fragment
    ttl = 64
    header_wo_csum = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        tos,
        total_len,
        ident & 0xFFFF,
        flags_frag,
        ttl,
        proto,
        0,
        src_bytes,
        dst_bytes,
    )
    csum = internet_checksum(header_wo_csum)
    return struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        tos,
        total_len,
        ident & 0xFFFF,
        flags_frag,
        ttl,
        proto,
        csum,
        src_bytes,
        dst_bytes,
    )


def build_ipv4_icmp_echo(
    src_ip: str,
    dst_ip: str = "1.1.1.1",
    ident: int = 0x4D51,
    seq: int = 1,
    payload: bytes = b"MASQUE-SNI-PROBE-2026",
) -> bytes:
    """Build a complete raw IPv4 ICMP Echo Request packet."""
    icmp_wo_csum = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + payload
    icmp_csum = internet_checksum(icmp_wo_csum)
    icmp = struct.pack("!BBHHH", 8, 0, icmp_csum, ident & 0xFFFF, seq & 0xFFFF) + payload
    ip_hdr = _build_ipv4_header(src_ip, dst_ip, proto=1, payload_len=len(icmp), ident=ident ^ seq)
    return ip_hdr + icmp


@dataclass
class ICMPReply:
    src_ip: str
    dst_ip: str
    ident: int
    seq: int
    payload: bytes


def parse_ipv4_icmp_reply(packet: bytes, expected_ident: Optional[int] = None) -> Optional[ICMPReply]:
    """Parse an IPv4 packet and return ICMPReply if it is a valid Echo Reply."""
    if len(packet) < 28 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 8:
        return None
    proto = packet[9]
    if proto != 1:
        return None
    src_ip = str(ipaddress.IPv4Address(packet[12:16]))
    dst_ip = str(ipaddress.IPv4Address(packet[16:20]))
    icmp = packet[ihl:]
    icmp_type, icmp_code, _csum, ident, seq = struct.unpack("!BBHHH", icmp[:8])
    if icmp_type != 0 or icmp_code != 0:
        return None
    if expected_ident is not None and ident != (expected_ident & 0xFFFF):
        return None
    return ICMPReply(src_ip=src_ip, dst_ip=dst_ip, ident=ident, seq=seq, payload=icmp[8:])


# ---------------------------------------------------------------------------
# IPv4 + UDP + DNS Query / Reply (Proves real L4 UDP traffic inside tunnel)
# ---------------------------------------------------------------------------

def _encode_dns_name(domain: str) -> bytes:
    parts = [p for p in domain.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        b = part.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def build_dns_query_payload(domain: str = "cloudflare.com", txid: Optional[int] = None) -> Tuple[int, bytes]:
    """Build a standard DNS A-record query wire payload."""
    if txid is None:
        txid = int.from_bytes(os.urandom(2), "big")
    # Flags: 0x0100 (Standard query, Recursion Desired)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return txid & 0xFFFF, header + question


def build_ipv4_udp_dns_query(
    src_ip: str,
    dst_ip: str = "1.1.1.1",
    domain: str = "cloudflare.com",
    src_port: int = 53123,
    dst_port: int = 53,
    txid: Optional[int] = None,
) -> Tuple[int, bytes]:
    """Build a complete raw IPv4/UDP/DNS query packet with valid IP & UDP checksums."""
    txid, dns_payload = build_dns_query_payload(domain=domain, txid=txid)
    udp_len = 8 + len(dns_payload)
    src_bytes = ipaddress.IPv4Address(src_ip).packed
    dst_bytes = ipaddress.IPv4Address(dst_ip).packed

    udp_wo_csum = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + dns_payload
    pseudo_hdr = struct.pack("!4s4sBBH", src_bytes, dst_bytes, 0, 17, udp_len)
    udp_csum = internet_checksum(pseudo_hdr + udp_wo_csum)
    if udp_csum == 0:
        udp_csum = 0xFFFF
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, udp_csum) + dns_payload
    ip_hdr = _build_ipv4_header(src_ip, dst_ip, proto=17, payload_len=len(udp), ident=txid)
    return txid, ip_hdr + udp


@dataclass
class DNSReply:
    txid: int
    rcode: int
    answer_count: int
    src_ip: str


def parse_ipv4_udp_dns_reply(packet: bytes, expected_txid: Optional[int] = None) -> Optional[DNSReply]:
    """Parse an IPv4/UDP packet and return DNSReply if it is a matching DNS response."""
    if len(packet) < 40 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 8 + 12:
        return None
    if packet[9] != 17:  # UDP
        return None
    src_ip = str(ipaddress.IPv4Address(packet[12:16]))
    udp = packet[ihl:]
    src_port, _dst_port, _udp_len, _csum = struct.unpack("!HHHH", udp[:8])
    if src_port != 53:
        return None
    dns = udp[8:]
    if len(dns) < 12:
        return None
    txid, flags, _qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", dns[:12])
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    if not is_response:
        return None
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        return None
    return DNSReply(txid=txid, rcode=rcode, answer_count=ancount, src_ip=src_ip)
