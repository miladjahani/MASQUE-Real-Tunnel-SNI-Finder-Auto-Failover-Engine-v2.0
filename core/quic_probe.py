"""
Zero-C-Extension RFC 9000 / RFC 9001 QUIC v1 Initial Packet Probe.

Builds a genuine encrypted QUIC v1 Initial packet (1242+ bytes, 20-byte DCID
required by Cloudflare WARP, HKDF-SHA256 initial keys, AES-128-GCM payload +
header protection, containing a real TLS 1.3 ClientHello with custom SNI & ALPN h3).

This lets the scanner test UDP/QUIC SNI passability even on Termux devices where
`aioquic` is not installed!
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .packets import encode_varint


# RFC 9001 Section 5.2: QUIC v1 Initial Salt
QUIC_V1_INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
QUIC_V1_VERSION = 0x00000001


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(secret, t + hkdf_label + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _build_tls13_client_hello(sni: str, alpn: str = "h3") -> bytes:
    """Build a minimal RFC 8446 TLS 1.3 ClientHello with SNI, ALPN, X25519 key_share, and QUIC transport params."""
    random_bytes = os.urandom(32)
    cipher_suites = struct.pack("!HHH", 0x1301, 0x1302, 0x1303)  # AES_128_GCM, AES_256_GCM, CHACHA20

    extensions = bytearray()

    # 1. server_name (0x0000)
    sni_bytes = sni.encode("ascii")
    sni_list = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_ext = struct.pack("!H", len(sni_list)) + sni_list
    extensions += struct.pack("!HH", 0x0000, len(sni_ext)) + sni_ext

    # 2. supported_versions (0x002b) -> TLS 1.3 (0x0304)
    sv_ext = struct.pack("!BH", 2, 0x0304)
    extensions += struct.pack("!HH", 0x002B, len(sv_ext)) + sv_ext

    # 3. supported_groups (0x000a) -> x25519 (0x001d), secp256r1 (0x0017)
    sg_ext = struct.pack("!HHH", 4, 0x001D, 0x0017)
    extensions += struct.pack("!HH", 0x000A, len(sg_ext)) + sg_ext

    # 4. signature_algorithms (0x000d)
    sa_list = struct.pack("!HHHH", 0x0403, 0x0804, 0x0401, 0x0503)
    sa_ext = struct.pack("!H", len(sa_list)) + sa_list
    extensions += struct.pack("!HH", 0x000D, len(sa_ext)) + sa_ext

    # 5. key_share (0x0033) -> random 32-byte X25519 pubkey
    ks_entry = struct.pack("!HH", 0x001D, 32) + os.urandom(32)
    ks_ext = struct.pack("!H", len(ks_entry)) + ks_entry
    extensions += struct.pack("!HH", 0x0033, len(ks_ext)) + ks_ext

    # 6. ALPN (0x0010) -> h3
    alpn_b = alpn.encode("ascii")
    alpn_list = struct.pack("!B", len(alpn_b)) + alpn_b
    alpn_ext = struct.pack("!H", len(alpn_list)) + alpn_list
    extensions += struct.pack("!HH", 0x0010, len(alpn_ext)) + alpn_ext

    # 7. quic_transport_parameters (0x0039) -> minimal valid params + initial_source_connection_id
    tp = bytearray()
    # max_idle_timeout (0x01) = 30000 ms
    val = encode_varint(30000)
    tp += encode_varint(0x01) + encode_varint(len(val)) + val
    # initial_max_data (0x04) = 1048576
    val = encode_varint(1048576)
    tp += encode_varint(0x04) + encode_varint(len(val)) + val
    # initial_max_stream_data_bidi_local (0x05) = 262144
    val = encode_varint(262144)
    tp += encode_varint(0x05) + encode_varint(len(val)) + val
    # initial_max_streams_bidi (0x08) = 16
    val = encode_varint(16)
    tp += encode_varint(0x08) + encode_varint(len(val)) + val
    # max_datagram_frame_size (0x20) = 65536 (RFC 9221)
    val = encode_varint(65536)
    tp += encode_varint(0x20) + encode_varint(len(val)) + val
    extensions += struct.pack("!HH", 0x0039, len(tp)) + tp

    body = (
        struct.pack("!H", 0x0303)  # legacy_version
        + random_bytes
        + b"\x00"  # legacy_session_id len = 0
        + struct.pack("!H", len(cipher_suites))
        + cipher_suites
        + b"\x01\x00"  # legacy_compression_methods
        + struct.pack("!H", len(extensions))
        + bytes(extensions)
    )
    # TLS Handshake header: ClientHello (0x01) + 3-byte length
    return b"\x01" + len(body).to_bytes(3, "big") + body


def build_quic_v1_initial_packet(sni: str, alpn: str = "h3", min_size: int = 1242) -> bytes:
    """
    Build a standards-compliant encrypted QUIC v1 Initial packet with a 20-byte DCID
    (matching Cloudflare WARP's requirement) and custom SNI.
    """
    dcid = os.urandom(20)
    scid = os.urandom(8)

    initial_secret = _hkdf_extract(QUIC_V1_INITIAL_SALT, dcid)
    client_initial_secret = _hkdf_expand_label(initial_secret, b"client in", 32)
    key = _hkdf_expand_label(client_initial_secret, b"quic key", 16)
    iv = _hkdf_expand_label(client_initial_secret, b"quic iv", 12)
    hp_key = _hkdf_expand_label(client_initial_secret, b"quic hp", 16)

    client_hello = _build_tls13_client_hello(sni=sni, alpn=alpn)
    # CRYPTO frame: type=0x06, offset=0, length, data
    crypto_frame = b"\x06\x00" + encode_varint(len(client_hello)) + client_hello

    # Pad to satisfy QUIC Initial >= 1200 bytes (1242 for Cloudflare WARP PMTUD floor)
    pn_len = 2
    pn_bytes = struct.pack("!H", 0)

    # Header before Length: 1 (first byte) + 4 (ver) + 1 (dcid len) + 20 + 1 (scid len) + 8 + 1 (token len) = 36
    # Plus 2 bytes for varint Length + pn_len + payload + 16 (GCM tag)
    overhead = 36 + 2 + pn_len + 16
    pad_len = max(0, min_size - overhead - len(crypto_frame))
    plaintext = crypto_frame + (b"\x00" * pad_len)

    # First byte: Long Header (0x80) | Fixed Bit (0x40) | Initial (0x00) | PN len-1 (0x01)
    first_byte = 0xC0 | (pn_len - 1)
    payload_total_len = pn_len + len(plaintext) + 16
    length_varint = encode_varint(payload_total_len)

    header_unprotected = (
        bytes([first_byte])
        + struct.pack("!I", QUIC_V1_VERSION)
        + bytes([len(dcid)])
        + dcid
        + bytes([len(scid)])
        + scid
        + b"\x00"  # token length = 0
        + length_varint
        + pn_bytes
    )

    # AEAD-AES-128-GCM encrypt payload (PN=0 -> nonce == iv)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, header_unprotected)

    # Header protection (RFC 9001 Section 5.4.1): sample starts 4 bytes after PN start
    sample = ciphertext[4 - pn_len : 4 - pn_len + 16]
    encryptor = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()

    protected_first = first_byte ^ (mask[0] & 0x0F)
    protected_pn = bytes(b ^ m for b, m in zip(pn_bytes, mask[1 : 1 + pn_len]))

    pn_offset = len(header_unprotected) - pn_len
    return (
        bytes([protected_first])
        + header_unprotected[1:pn_offset]
        + protected_pn
        + ciphertext
    )


@dataclass
class QuicProbeResult:
    ok: bool
    rtt_ms: Optional[float] = None
    response_bytes: int = 0
    error: Optional[str] = None


class _UDPProbeProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]):
        self.future = future

    def datagram_received(self, data: bytes, addr) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


async def probe_quic_initial(
    endpoint_ip: str,
    port: int,
    sni: str,
    timeout: float = 3.0,
) -> QuicProbeResult:
    """Send a real QUIC v1 Initial packet with custom SNI and wait for server Initial/Retry."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    transport = None
    try:
        packet = build_quic_v1_initial_packet(sni=sni, alpn="h3")
        t0 = time.perf_counter()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPProbeProtocol(fut),
            remote_addr=(endpoint_ip, port),
        )
        transport.sendto(packet)
        resp = await asyncio.wait_for(fut, timeout=timeout)
        rtt_ms = (time.perf_counter() - t0) * 1000.0
        # Valid QUIC Long Header response has top bit set (0x80)
        if len(resp) >= 16 and (resp[0] & 0x80):
            return QuicProbeResult(ok=True, rtt_ms=round(rtt_ms, 2), response_bytes=len(resp))
        return QuicProbeResult(ok=False, error="Invalid non-QUIC UDP response")
    except asyncio.TimeoutError:
        return QuicProbeResult(ok=False, error="QUIC timeout (UDP/SNI blocked)")
    except Exception as exc:
        return QuicProbeResult(ok=False, error=str(exc))
    finally:
        if transport is not None:
            transport.close()
