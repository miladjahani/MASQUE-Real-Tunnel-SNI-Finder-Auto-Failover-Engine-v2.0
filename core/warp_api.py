"""
Cloudflare WARP MASQUE Account Registration, Key Enrollment & mTLS Cert Material.

Produces `usque`-compatible `config.json` files and generates runtime self-signed
ECDSA P-256 client certificates + SPKI SHA-256 server public key pins.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import ssl
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import NameOID


CF_API_BASE = "https://api.cloudflareclient.com/v0a4471"
CF_CLIENT_VERSION = "a-6.35-4471"
DEFAULT_H3_ENDPOINT = "162.159.198.1"
DEFAULT_H2_ENDPOINT = "162.159.198.2"
DEFAULT_SNI_CONSUMER = "consumer-masque.cloudflareclient.com"
DEFAULT_SNI_ZT = "zt-masque.cloudflareclient.com"


@dataclass
class WarpMasqueAccount:
    """Holds all credentials required to establish a real Cloudflare WARP MASQUE tunnel."""

    private_key_b64: str  # Base64 ASN.1 DER ECDSA P-256 private key (usque format)
    endpoint_pub_key_pem: str  # PEM PKIX ECDSA public key of Cloudflare WARP endpoint
    endpoint_v4: str
    endpoint_v6: str
    endpoint_h2_v4: str
    endpoint_h2_v6: str
    ipv4: str
    ipv6: str
    device_id: str
    access_token: str
    license: str = ""

    def to_usque_dict(self) -> Dict[str, Any]:
        return {
            "private_key": self.private_key_b64,
            "endpoint_v4": self.endpoint_v4,
            "endpoint_v6": self.endpoint_v6,
            "endpoint_h2_v4": self.endpoint_h2_v4,
            "endpoint_h2_v6": self.endpoint_h2_v6,
            "endpoint_pub_key": self.endpoint_pub_key_pem,
            "license": self.license,
            "id": self.device_id,
            "access_token": self.access_token,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
        }

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_usque_dict(), indent=2), encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return p

    @classmethod
    def load(cls, path: str | Path) -> "WarpMasqueAccount":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            private_key_b64=raw["private_key"],
            endpoint_pub_key_pem=raw["endpoint_pub_key"],
            endpoint_v4=raw.get("endpoint_v4") or DEFAULT_H3_ENDPOINT,
            endpoint_v6=raw.get("endpoint_v6", ""),
            endpoint_h2_v4=raw.get("endpoint_h2_v4") or DEFAULT_H2_ENDPOINT,
            endpoint_h2_v6=raw.get("endpoint_h2_v6", ""),
            ipv4=raw.get("ipv4") or "172.16.0.2",
            ipv6=raw.get("ipv6", ""),
            device_id=raw.get("id", ""),
            access_token=raw.get("access_token", ""),
            license=raw.get("license", ""),
        )

    def load_private_key(self) -> ec.EllipticCurvePrivateKey:
        der = base64.b64decode(self.private_key_b64)
        key = serialization.load_der_private_key(der, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise TypeError("WARP MASQUE private key must be ECDSA")
        return key

    def get_client_cert_and_key_pem(self) -> Tuple[bytes, bytes]:
        """
        Generate an ephemeral self-signed X.509 client certificate from the enrolled
        ECDSA private key. Cloudflare WARP verifies only the public key inside the cert.
        """
        priv_key = self.load_private_key()
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "warp-masque-client")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(priv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .sign(priv_key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = priv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return cert_pem, key_pem

    def get_endpoint_spki_sha256(self) -> bytes:
        """Compute raw SHA-256 digest of the pinned endpoint's PKIX SPKI DER bytes."""
        pub = serialization.load_pem_public_key(self.endpoint_pub_key_pem.encode("utf-8"))
        spki_der = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(spki_der).digest()

    def get_endpoint_spki_sha256_b64(self) -> str:
        """Base64-encoded SPKI SHA-256 pin (used by Husi / sing-box)."""
        return base64.b64encode(self.get_endpoint_spki_sha256()).decode("ascii")


def verify_peer_cert_spki(peer_cert_der: bytes, expected_spki_sha256: bytes) -> bool:
    """Verify peer TLS certificate against pinned Cloudflare WARP SPKI SHA-256."""
    cert = x509.load_der_x509_certificate(peer_cert_der)
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).digest() == expected_spki_sha256


def build_mtls_ssl_context(
    account: WarpMasqueAccount,
    alpn_protocols: list[str],
) -> Tuple[ssl.SSLContext, str, str]:
    """
    Build a TLS 1.3 SSLContext with the WARP mTLS client certificate loaded.
    Hostname verification is disabled because we strictly pin the peer's SPKI SHA-256
    after handshake, enabling arbitrary SNI spoofing safely without MITM risk.

    Returns `(ssl_context, cert_tmp_path, key_tmp_path)` so caller can clean up temp files.
    """
    cert_pem, key_pem = account.get_client_cert_and_key_pem()
    cert_fd, cert_path = tempfile.mkstemp(prefix="masque_cert_", suffix=".pem")
    key_fd, key_path = tempfile.mkstemp(prefix="masque_key_", suffix=".pem")
    with os.fdopen(cert_fd, "wb") as f:
        f.write(cert_pem)
    with os.fdopen(key_fd, "wb") as f:
        f.write(key_pem)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(alpn_protocols)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return ctx, cert_path, key_path


def _cf_api_request(
    method: str,
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": CF_CLIENT_VERSION,
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _strip_port(host_port: str) -> str:
    if not host_port:
        return ""
    if host_port.startswith("["):
        end = host_port.find("]")
        return host_port[1:end] if end != -1 else host_port
    if host_port.count(":") == 1:
        return host_port.split(":", 1)[0]
    return host_port


def register_warp_masque_account(
    device_name: str = "MASQUE-Finder",
    jwt_token: Optional[str] = None,
    timeout: float = 15.0,
) -> WarpMasqueAccount:
    """
    Register a fresh Cloudflare WARP device and enroll an ECDSA P-256 key
    for MASQUE (Connect-IP) tunneling.
    """
    # Step 1: Initial device registration with X25519 key
    wg_priv = x25519.X25519PrivateKey.generate()
    wg_pub_b64 = base64.b64encode(
        wg_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    reg_payload = {
        "key": wg_pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": now_iso,
        "model": "PC",
        "serial_number": "",
        "name": device_name,
        "locale": "en_US",
    }
    extra_headers = {}
    if jwt_token:
        extra_headers["CF-Access-Jwt-Assertion"] = jwt_token

    reg_resp = _cf_api_request("POST", f"{CF_API_BASE}/reg", reg_payload, headers=extra_headers, timeout=timeout)
    device_id = reg_resp["id"]
    token = reg_resp["token"]
    license_key = reg_resp.get("account", {}).get("license", "")

    # Step 2: Generate ECDSA P-256 keypair and enroll for MASQUE
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_priv_der = ec_priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ec_pub_spki_der = ec_priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    ec_pub_b64 = base64.b64encode(ec_pub_spki_der).decode("ascii")

    enroll_payload = {
        "key": ec_pub_b64,
        "key_type": "secp256r1",
        "tunnel_type": "masque",
    }
    enroll_resp = _cf_api_request(
        "PATCH",
        f"{CF_API_BASE}/reg/{device_id}",
        enroll_payload,
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
    )

    cfg = enroll_resp.get("config", reg_resp.get("config", {}))
    peers = cfg.get("peers", [{}])
    peer0 = peers[0] if peers else {}
    ep = peer0.get("endpoint", {})
    iface = cfg.get("interface", {}).get("addresses", {})

    endpoint_v4 = _strip_port(ep.get("v4", "")) or DEFAULT_H3_ENDPOINT
    endpoint_v6 = _strip_port(ep.get("v6", ""))
    endpoint_pub_key = peer0.get("public_key", "")
    # Ensure PEM format for endpoint_pub_key
    if endpoint_pub_key and "BEGIN PUBLIC KEY" not in endpoint_pub_key:
        lines = [endpoint_pub_key[i : i + 64] for i in range(0, len(endpoint_pub_key), 64)]
        endpoint_pub_key = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"

    return WarpMasqueAccount(
        private_key_b64=base64.b64encode(ec_priv_der).decode("ascii"),
        endpoint_pub_key_pem=endpoint_pub_key,
        endpoint_v4=endpoint_v4,
        endpoint_v6=endpoint_v6,
        endpoint_h2_v4=DEFAULT_H2_ENDPOINT,
        endpoint_h2_v6="",
        ipv4=iface.get("v4", "172.16.0.2"),
        ipv6=iface.get("v6", ""),
        device_id=device_id,
        access_token=token,
        license=license_key,
    )
