"""
Adaptive Multi-Stage MASQUE SNI & Endpoint Scanner.

Tests combinations of (Transport [H3/QUIC, H2/TCP], WARP Endpoint IP, Port, SNI)
concurrently with real end-to-end tunnel verification, ranks results by stability
and in-tunnel RTT, and supports CIDR expansion for Cloudflare WARP IP ranges.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .h2_masque import TunnelTestResult, test_h2_masque_sni
from .h3_masque import HAS_AIOQUIC, test_h3_masque_sni
from .warp_api import WarpMasqueAccount


DEFAULT_MASQUE_PORTS = [443, 8443, 2053, 2083, 2087, 2096]


def load_lines_file(path: str | Path) -> List[str]:
    lines: List[str] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def expand_endpoints(items: Sequence[str], max_per_cidr: int = 4) -> List[str]:
    """Expand IP addresses and CIDR subnets into a deduplicated list of candidate IPs."""
    out: List[str] = []
    seen = set()
    for item in items:
        item = item.strip()
        if not item:
            continue
        if "/" in item:
            try:
                net = ipaddress.ip_network(item, strict=False)
                hosts = list(net.hosts())
                if len(hosts) > max_per_cidr:
                    chosen = random.sample(hosts, max_per_cidr)
                else:
                    chosen = hosts
                for h in chosen:
                    s = str(h)
                    if s not in seen:
                        seen.add(s)
                        out.append(s)
            except ValueError:
                continue
        else:
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out


@dataclass
class ScanConfig:
    transports: List[str]  # ["h2"], ["h3"], or ["h3", "h2"]
    endpoints: List[str]
    ports: List[int]
    snis: List[str]
    concurrency: int = 8
    icmp_count: int = 3
    verify_dns: bool = True
    verify_pin: bool = True
    timeout: float = 5.0
    stop_after_verified: int = 0  # 0 = scan all; >0 = stop early once N verified tunnels found


async def run_masque_scan(
    account: WarpMasqueAccount,
    config: ScanConfig,
    on_result: Optional[Callable[[TunnelTestResult, int, int], None]] = None,
) -> List[TunnelTestResult]:
    """
    Execute the multi-stage MASQUE SNI + Endpoint scan concurrently.
    Returns all results sorted from best to worst.
    """
    tasks_spec: List[Tuple[str, str, int, str]] = []
    for transport in config.transports:
        for ep in config.endpoints:
            for port in config.ports:
                for sni in config.snis:
                    tasks_spec.append((transport, ep, port, sni))

    total = len(tasks_spec)
    sem = asyncio.Semaphore(max(1, config.concurrency))
    results: List[TunnelTestResult] = []
    verified_count = 0
    done_count = 0
    stop_event = asyncio.Event()

    async def _worker(transport: str, ep: str, port: int, sni: str) -> None:
        nonlocal verified_count, done_count
        if stop_event.is_set():
            return
        async with sem:
            if stop_event.is_set():
                return
            if transport == "h2":
                res = await test_h2_masque_sni(
                    account=account,
                    endpoint=ep,
                    port=port,
                    sni=sni,
                    icmp_count=config.icmp_count,
                    verify_dns=config.verify_dns,
                    verify_pin=config.verify_pin,
                    timeout=config.timeout,
                )
            else:
                res = await test_h3_masque_sni(
                    account=account,
                    endpoint=ep,
                    port=port,
                    sni=sni,
                    icmp_count=config.icmp_count,
                    verify_dns=config.verify_dns,
                    timeout=config.timeout,
                )
            results.append(res)
            done_count += 1
            if res.is_working:
                verified_count += 1
                if config.stop_after_verified > 0 and verified_count >= config.stop_after_verified:
                    stop_event.set()
            if on_result:
                on_result(res, done_count, total)

    coros = [_worker(t, ep, p, s) for (t, ep, p, s) in tasks_spec]
    await asyncio.gather(*coros)

    results.sort(
        key=lambda r: (
            1 if r.is_working else 0,
            r.score,
            -(r.packet_loss_pct),
            -(r.tunnel_rtt_avg_ms if r.tunnel_rtt_avg_ms is not None else 99999.0),
        ),
        reverse=True,
    )
    return results
