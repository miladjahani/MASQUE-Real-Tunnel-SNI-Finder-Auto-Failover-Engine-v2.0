"""
Auto-Failover Real MASQUE Tunnel Manager & Health Watchdog.

Guarantees resilient connectivity under hostile DPI / changing ISP conditions:
1. Ranked failover across verified (transport [H3/QUIC -> H2/TCP], endpoint, port, SNI).
2. If `usque` binary is available, runs a full userspace SOCKS5/HTTP L3->L4 tunnel
   and continuously verifies real end-to-end traffic through `127.0.0.1:<port>`.
3. If `usque` is not installed, runs a built-in pure-Python persistent H2 MASQUE
   Connect-IP keepalive tunnel with live ICMP/DNS health monitoring & auto-rotation.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import signal
import time
from pathlib import Path
from typing import List, Optional

from .exporters import build_usque_command
from .h2_masque import H2MasqueTunnel, TunnelTestResult
from .packets import build_ipv4_icmp_echo, parse_ipv4_icmp_reply
from .warp_api import WarpMasqueAccount


async def check_socks5_connectivity(
    socks_host: str = "127.0.0.1",
    socks_port: int = 1080,
    target_host: str = "1.1.1.1",
    target_port: int = 80,
    timeout: float = 6.0,
) -> tuple[bool, Optional[float], Optional[str]]:
    """
    Perform a real SOCKS5 CONNECT + HTTP GET `/cdn-cgi/trace` through the local
    MASQUE tunnel to confirm real internet egress (not just an open local port).
    """
    t0 = time.perf_counter()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(socks_host, socks_port), timeout=timeout
        )
        # SOCKS5 greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        greet = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if greet != b"\x05\x00":
            return False, None, f"SOCKS5 auth rejected: {greet!r}"

        # SOCKS5 CONNECT request (ATYP=3 domain)
        host_b = target_host.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + target_port.to_bytes(2, "big")
        writer.write(req)
        await writer.drain()
        rep = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if rep[1] != 0x00:
            return False, None, f"SOCKS5 CONNECT failed (code={rep[1]})"
        atyp = rep[3]
        if atyp == 1:
            await reader.readexactly(4 + 2)
        elif atyp == 3:
            alen = (await reader.readexactly(1))[0]
            await reader.readexactly(alen + 2)
        elif atyp == 4:
            await reader.readexactly(16 + 2)

        # Send real HTTP request through the MASQUE tunnel
        http_req = (
            f"GET /cdn-cgi/trace HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"User-Agent: masque-watchdog/2.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(http_req)
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        text = resp.decode("latin1", errors="ignore")
        if "200 OK" in text and ("warp=" in text or "colo=" in text):
            colo = ""
            for line in text.splitlines():
                if line.startswith("colo="):
                    colo = line.split("=", 1)[1].strip()
                    break
            return True, rtt_ms, colo or "OK"
        return False, rtt_ms, "Unexpected HTTP response through tunnel"
    except Exception as exc:
        return False, None, str(exc)
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class MasqueFailoverManager:
    """
    Runs a real MASQUE tunnel with automatic SNI/Endpoint/Transport failover.
    """

    def __init__(
        self,
        account: WarpMasqueAccount,
        candidates: List[TunnelTestResult],
        work_dir: str | Path,
        socks_port: int = 1080,
        health_interval: float = 15.0,
        max_consecutive_failures: int = 2,
    ):
        self.account = account
        self.candidates = candidates
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.socks_port = socks_port
        self.health_interval = health_interval
        self.max_consecutive_failures = max_consecutive_failures
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def _prepare_candidate_config(self, cand: TunnelTestResult) -> Path:
        cfg_acc = WarpMasqueAccount(
            private_key_b64=self.account.private_key_b64,
            endpoint_pub_key_pem=self.account.endpoint_pub_key_pem,
            endpoint_v4=cand.endpoint if cand.transport == "h3" else self.account.endpoint_v4,
            endpoint_v6=self.account.endpoint_v6,
            endpoint_h2_v4=cand.endpoint if cand.transport == "h2" else self.account.endpoint_h2_v4,
            endpoint_h2_v6=self.account.endpoint_h2_v6,
            ipv4=self.account.ipv4,
            ipv6=self.account.ipv6,
            device_id=self.account.device_id,
            access_token=self.account.access_token,
            license=self.account.license,
        )
        return cfg_acc.save(self.work_dir / "active_usque_config.json")

    async def run_usque_watchdog(self, usque_bin: str) -> None:
        """Launch `usque socks` and automatically rotate SNI/Endpoint/Transport on failure."""
        idx = 0
        total = len(self.candidates)
        while not self._stop and total > 0:
            cand = self.candidates[idx % total]
            cfg_path = self._prepare_candidate_config(cand)
            args = [
                usque_bin,
                "socks",
                "-c",
                str(cfg_path),
                "-b",
                "127.0.0.1",
                "-p",
                str(self.socks_port),
                "-P",
                str(cand.port),
                "-s",
                cand.sni,
            ]
            if cand.transport == "h2":
                args.append("--http2")

            print(
                f"\n[TUNNEL] اتصال فعال با usque -> {cand.transport.upper()} | "
                f"{cand.endpoint}:{cand.port} | SNI={cand.sni} | SOCKS5=127.0.0.1:{self.socks_port}"
            )
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )

            # Give usque a short warm-up window
            await asyncio.sleep(2.5)
            failures = 0
            while not self._stop:
                if proc.returncode is not None:
                    print(f"[WARN] پروسه usque بسته شد (کد={proc.returncode}). سوییچ به SNI بعدی...")
                    break

                ok, rtt, info = await check_socks5_connectivity(
                    socks_host="127.0.0.1", socks_port=self.socks_port, timeout=6.0
                )
                if ok:
                    failures = 0
                    print(
                        f"[OK] تونل سالم است | {cand.transport.upper()} | SNI={cand.sni} | "
                        f"RTT={rtt}ms | Edge={info}"
                    )
                else:
                    failures += 1
                    print(
                        f"[FAIL {failures}/{self.max_consecutive_failures}] افت اتصال روی SNI={cand.sni}: {info}"
                    )
                    if failures >= self.max_consecutive_failures:
                        print("[ROTATE] تغییر خودکار به پروفایل پشتیبان بعدی (H3/H2 + SNI جدید)...")
                        break

                await asyncio.sleep(self.health_interval)

            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    proc.kill()
            idx += 1

    async def run_native_h2_watchdog(self) -> None:
        """
        Pure-Python persistent MASQUE-over-HTTP/2 tunnel watchdog (when `usque` is not installed).
        Maintains a real live `cf-connect-ip` tunnel with continuous ICMP keepalives & auto-failover.
        """
        h2_cands = [c for c in self.candidates if c.transport == "h2"] or self.candidates
        idx = 0
        seq = 1
        while not self._stop and h2_cands:
            cand = h2_cands[idx % len(h2_cands)]
            print(
                f"\n[NATIVE-H2] برقراری تونل واقعی Python H2 MASQUE -> "
                f"{cand.endpoint}:{cand.port} | SNI={cand.sni}"
            )
            tunnel = H2MasqueTunnel(
                account=self.account,
                endpoint=cand.endpoint,
                port=cand.port,
                sni=cand.sni,
                verify_pin=True,
                connect_timeout=6.0,
            )
            try:
                await tunnel.connect()
                print(
                    f"[CONNECTED] تونل برقرار شد (TLS={tunnel.tls_rtt_ms}ms, CONNECT={tunnel.connect_rtt_ms}ms). "
                    f"برای ایجاد پروکسی SOCKS5 کامل، باینری usque را با install_termux.sh نصب کنید."
                )
                src_ip = self.account.ipv4 or "172.16.0.2"
                ident = os.getpid() & 0xFFFF
                failures = 0
                while not self._stop:
                    pkt = build_ipv4_icmp_echo(src_ip=src_ip, dst_ip="1.1.1.1", ident=ident, seq=seq)
                    t0 = time.perf_counter()
                    await tunnel.send_ip_packet(pkt)
                    got = False
                    deadline = t0 + 3.0
                    while time.perf_counter() < deadline:
                        try:
                            pkts = await tunnel.recv_ip_packets(timeout=max(0.1, deadline - time.perf_counter()))
                        except asyncio.TimeoutError:
                            break
                        for ip_pkt in pkts:
                            rep = parse_ipv4_icmp_reply(ip_pkt, expected_ident=ident)
                            if rep and rep.seq == seq:
                                rtt = round((time.perf_counter() - t0) * 1000.0, 2)
                                print(f"[ALIVE] تونل زنده است | SNI={cand.sni} | ICMP seq={seq} | RTT={rtt}ms")
                                got = True
                                failures = 0
                                break
                        if got:
                            break
                    seq = (seq + 1) & 0xFFFF
                    if not got:
                        failures += 1
                        print(f"[WARN] پاسخ ICMP دریافت نشد ({failures}/{self.max_consecutive_failures})")
                        if failures >= self.max_consecutive_failures:
                            break
                    await asyncio.sleep(self.health_interval)
            except Exception as exc:
                print(f"[ERR] خطای تونل روی {cand.endpoint} (SNI={cand.sni}): {exc}")
            finally:
                await tunnel.close()
            idx += 1

    async def start(self) -> None:
        """Start best available tunnel backend (`usque` SOCKS5 if present, else native H2 watchdog)."""
        usque_bin = shutil.which("usque") or (
            str(Path("./usque").resolve()) if Path("./usque").is_file() else None
        )
        if usque_bin:
            await self.run_usque_watchdog(usque_bin)
        else:
            print(
                "[INFO] باینری `usque` پیدا نشد؛ حالت Native Python H2 Keepalive اجرا می‌شود.\n"
                "       برای پروکسی SOCKS5/HTTP کامل، دستور `bash install_termux.sh` را اجرا کنید."
            )
            await self.run_native_h2_watchdog()
