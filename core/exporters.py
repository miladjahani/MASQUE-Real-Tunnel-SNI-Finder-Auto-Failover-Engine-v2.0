"""
Config Exporters for `usque`, `sing-box` / `Husi` / `NekoBox`, JSON, and CSV.
"""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List

from .h2_masque import TunnelTestResult
from .warp_api import WarpMasqueAccount


def build_singbox_masque_outbound(
    account: WarpMasqueAccount,
    winner: TunnelTestResult,
    tag: str = "warp-masque-best",
) -> Dict[str, Any]:
    """
    Build a ready-to-import `sing-box` / `Husi` / `NekoBox` MASQUE outbound JSON
    using the winning verified (transport, endpoint, port, sni) and client mTLS cert.
    """
    cert_pem, key_pem = account.get_client_cert_and_key_pem()
    spki_pin_b64 = account.get_endpoint_spki_sha256_b64() if account.endpoint_pub_key_pem else ""

    tls_cfg: Dict[str, Any] = {
        "enabled": True,
        "server_name": winner.sni,
        "alpn": ["h2"] if winner.transport == "h2" else ["h3"],
        "certificate": cert_pem.decode("utf-8"),
        "key": key_pem.decode("utf-8"),
    }
    if spki_pin_b64:
        tls_cfg["certificate_public_key_sha256"] = [spki_pin_b64]
    else:
        tls_cfg["insecure"] = True

    outbound: Dict[str, Any] = {
        "type": "masque",
        "tag": tag,
        "server": winner.endpoint,
        "server_port": winner.port,
        "local_address": [f"{account.ipv4}/32"] + ([f"{account.ipv6}/128"] if account.ipv6 else []),
        "protocol": "cf-connect-ip",
        "path": "/",
        "http_version": "h2" if winner.transport == "h2" else "h3",
        "http2_connect_mode": "plain",
        "capsule_include_context_id": False,
        "headers": {
            "Host": "cloudflareaccess.com",
            "cf-connect-proto": "cf-connect-ip",
            "pq-enabled": "false",
        },
        "tls": tls_cfg,
    }
    return outbound


def build_usque_command(config_path: str, winner: TunnelTestResult, socks_port: int = 1080) -> str:
    """Build exact `usque` CLI command to start a local SOCKS5 proxy using the winning profile."""
    parts = [
        "usque",
        "socks",
        "-c",
        config_path,
        "-b",
        "127.0.0.1",
        "-p",
        str(socks_port),
        "-P",
        str(winner.port),
        "-s",
        winner.sni,
    ]
    if winner.transport == "h2":
        parts.append("--http2")
    return " ".join(parts)


def export_all_artifacts(
    account: WarpMasqueAccount,
    results: List[TunnelTestResult],
    out_dir: str | Path,
    socks_port: int = 1080,
) -> Dict[str, Path]:
    """Export JSON report, CSV table, updated `usque_config.json`, and `singbox_masque.json`."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    exported: Dict[str, Path] = {}

    # 1. Full JSON report
    json_path = out_path / "scan_results.json"
    json_path.write_text(
        json.dumps([asdict(r) for r in results], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    exported["json"] = json_path

    # 2. CSV report
    csv_path = out_path / "scan_results.csv"
    fieldnames = [
        "score",
        "transport",
        "endpoint",
        "port",
        "sni",
        "stage_reached",
        "pin_verified",
        "tls_rtt_ms",
        "connect_rtt_ms",
        "tunnel_rtt_avg_ms",
        "tunnel_jitter_ms",
        "packet_loss_pct",
        "dns_verified",
        "error",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            d = asdict(r)
            writer.writerow({k: d.get(k) for k in fieldnames})
    exported["csv"] = csv_path

    # 3. Winning configs (if at least one candidate passed TLS or tunnel)
    if results:
        winner = results[0]
        # Updated usque config.json with winning endpoint
        updated_acc = WarpMasqueAccount(
            private_key_b64=account.private_key_b64,
            endpoint_pub_key_pem=account.endpoint_pub_key_pem,
            endpoint_v4=winner.endpoint if winner.transport == "h3" else account.endpoint_v4,
            endpoint_v6=account.endpoint_v6,
            endpoint_h2_v4=winner.endpoint if winner.transport == "h2" else account.endpoint_h2_v4,
            endpoint_h2_v6=account.endpoint_h2_v6,
            ipv4=account.ipv4,
            ipv6=account.ipv6,
            device_id=account.device_id,
            access_token=account.access_token,
            license=account.license,
        )
        usque_cfg_path = updated_acc.save(out_path / "usque_config.json")
        exported["usque_config"] = usque_cfg_path

        # sing-box / Husi full client config
        sb_outbound = build_singbox_masque_outbound(updated_acc, winner)
        sb_full = {
            "log": {"level": "info"},
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": socks_port,
                }
            ],
            "outbounds": [
                sb_outbound,
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"final": sb_outbound["tag"]},
        }
        sb_path = out_path / "singbox_masque.json"
        sb_path.write_text(json.dumps(sb_full, indent=2, ensure_ascii=False), encoding="utf-8")
        exported["singbox_config"] = sb_path

        # Launch script for Termux/Linux
        cmd = build_usque_command(str(usque_cfg_path), winner, socks_port=socks_port)
        run_sh = out_path / "run_best_tunnel.sh"
        run_sh.write_text(
            f"#!/usr/bin/env bash\nset -e\necho 'Starting MASQUE tunnel ({winner.transport.upper()} | {winner.endpoint}:{winner.port} | SNI={winner.sni})...'\nexec {cmd}\n",
            encoding="utf-8",
        )
        run_sh.chmod(0o755)
        exported["run_script"] = run_sh

    return exported
