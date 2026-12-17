#!/usr/bin/env python3
"""
MASQUE Real-Tunnel SNI Finder & Auto-Failover Engine (v2.0)
ساخته‌شده برای تست واقعی تونل MASQUE (HTTP/3 QUIC + HTTP/2 TCP) و اتصال پایدار در هر شرایط شبکه.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
from pathlib import Path
from typing import List

from core import __version__
from core.exporters import build_usque_command, export_all_artifacts
from core.h2_masque import TunnelTestResult
from core.h3_masque import HAS_AIOQUIC
from core.scanner import (
    DEFAULT_MASQUE_PORTS,
    ScanConfig,
    expand_endpoints,
    load_lines_file,
    run_masque_scan,
)
from core.tunnel_manager import MasqueFailoverManager
from core.warp_api import (
    DEFAULT_H2_ENDPOINT,
    DEFAULT_H3_ENDPOINT,
    WarpMasqueAccount,
    register_warp_masque_account,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = BASE_DIR / "warp_masque_account.json"
DEFAULT_SNI_FILE = BASE_DIR / "wordlists" / "sni_candidates.txt"
DEFAULT_EP_FILE = BASE_DIR / "wordlists" / "warp_endpoints.txt"
DEFAULT_OUT_DIR = BASE_DIR / "output"

# ANSI Colors for Termux / Linux
G = "\033[92m"
Y = "\033[93m"
R = "\033[91m"
C = "\033[96m"
B = "\033[1m"
D = "\033[2m"
N = "\033[0m"


def banner() -> None:
    print(f"""{C}{B}
╔══════════════════════════════════════════════════════════════════╗
║   MASQUE Real-Tunnel SNI Finder & Failover Engine  v{__version__}        ║
║   تست واقعی تونل Connect-IP (H3/QUIC + H2/TCP) | بهینه برای Termux ║
╚══════════════════════════════════════════════════════════════════╝{N}""")


def print_result_row(res: TunnelTestResult, done: int, total: int) -> None:
    if res.is_working:
        tag = f"{G}VERIFIED{N}"
        detail = (
            f"TunnelRTT={res.tunnel_rtt_avg_ms}ms | Loss={res.packet_loss_pct}% | "
            f"DNS={'OK' if res.dns_verified else 'NO'} | Score={res.score}"
        )
    elif res.stage_reached == "connect_ok":
        tag = f"{Y}CONN_OK {N}"
        detail = f"HTTP={res.connect_status} | TunnelDrop (Loss=100%)"
    elif res.stage_reached == "tls_ok":
        tag = f"{Y}TLS_ONLY{N}"
        detail = f"TLS={res.tls_rtt_ms}ms | Pin={'OK' if res.pin_verified else 'NO'} | {res.error or res.extra.get('note', '')}"
    else:
        tag = f"{R}FAILED  {N}"
        detail = (res.error or "timeout")[:52]

    print(
        f"[{done:03d}/{total:03d}] {tag} | {res.transport.upper():2s} | "
        f"{res.endpoint:15s}:{res.port:<4d} | {res.sni:34s} | {detail}"
    )


def print_summary_table(results: List[TunnelTestResult], top_n: int = 12) -> None:
    print(f"\n{B}{C}═══ برترین پروفایل‌های تاییدشده (مرتب‌شده بر اساس امتیاز واقعی تونل) ═══{N}")
    header = (
        f"{'#':>2} | {'Score':>5} | {'Proto':>5} | {'Endpoint:Port':<21} | "
        f"{'SNI':<34} | {'RTT(ms)':>7} | {'Loss%':>5} | {'DNS':>3} | {'Stage'}"
    )
    print(header)
    print("-" * len(header))
    for i, r in enumerate(results[:top_n], 1):
        rtt_s = f"{r.tunnel_rtt_avg_ms:.1f}" if r.tunnel_rtt_avg_ms is not None else "-"
        dns_s = "YES" if r.dns_verified else "NO"
        color = G if r.is_working else (Y if r.stage_reached in ("connect_ok", "tls_ok") else R)
        print(
            f"{color}{i:2d} | {r.score:5.1f} | {r.transport.upper():>5} | "
            f"{r.endpoint + ':' + str(r.port):<21} | {r.sni:<34} | "
            f"{rtt_s:>7} | {r.packet_loss_pct:5.1f} | {dns_s:>3} | {r.stage_reached}{N}"
        )


def cmd_doctor(_args: argparse.Namespace) -> int:
    banner()
    print(f"{B}بررسی وضعیت محیط اجرا:{N}")
    print(f"  - Python:     {sys.version.split()[0]}")
    print(f"  - H2 MASQUE:  {G}فعال (TCP/443 — عبور از فیلترینگ UDP){N}")
    if HAS_AIOQUIC:
        print(f"  - H3 MASQUE:  {G}فعال کامل با aioquic (QUIC + HTTP/3 DATAGRAM){N}")
    else:
        print(f"  - H3 MASQUE:  {Y}حالت سبک QUIC v1 Initial Probe (برای تست کامل H3 دستور pip install aioquic بزنید){N}")
    usque_bin = shutil.which("usque") or (str(Path("./usque").resolve()) if Path("./usque").is_file() else None)
    if usque_bin:
        print(f"  - usque CLI:  {G}نصب‌شده ({usque_bin}) — آماده ساخت پروکسی SOCKS5/HTTP{N}")
    else:
        print(f"  - usque CLI:  {Y}نصب نیست (با bash install_termux.sh نصب می‌شود){N}")
    if DEFAULT_CONFIG.exists():
        print(f"  - اکانت WARP: {G}آماده ({DEFAULT_CONFIG}){N}")
    else:
        print(f"  - اکانت WARP: {Y}هنوز ثبت‌نام نشده — دستور python3 masque_finder.py register را بزنید{N}")
    return 0


def cmd_register(args: argparse.Namespace) -> int:
    banner()
    print(f"{C}در حال ثبت‌نام دستگاه جدید در Cloudflare WARP و فعال‌سازی کلید ECDSA P-256 برای MASQUE...{N}")
    try:
        acc = register_warp_masque_account(device_name=args.name, jwt_token=args.jwt)
        saved = acc.save(args.config)
        print(f"{G}✔ اکانت WARP MASQUE با موفقیت ساخته و ذخیره شد:{N} {saved}")
        print(f"  Device ID:    {acc.device_id}")
        print(f"  Tunnel IPv4:  {acc.ipv4}")
        print(f"  H3 Endpoint:  {acc.endpoint_v4}")
        print(f"  H2 Endpoint:  {acc.endpoint_h2_v4}")
        print(f"  SPKI Pin B64: {acc.get_endpoint_spki_sha256_b64()}")
        return 0
    except Exception as exc:
        print(f"{R}✘ خطا در ثبت‌نام اکانت WARP:{N} {exc}")
        print(f"{Y}نکته:{N} اگر دسترسی به api.cloudflareclient.com روی شبکه شما مسدود است، هنگام ثبت‌نام یک‌بار با VPN یا فایل config.json آماده (از usque) وارد شوید.")
        return 1


def _load_or_register_account(config_path: Path, auto_register: bool = False) -> WarpMasqueAccount:
    if config_path.exists():
        return WarpMasqueAccount.load(config_path)
    if auto_register:
        print(f"{Y}فایل اکانت پیدا نشد؛ در حال ثبت‌نام خودکار در Cloudflare WARP...{N}")
        acc = register_warp_masque_account()
        acc.save(config_path)
        return acc
    raise FileNotFoundError(
        f"فایل اکانت WARP یافت نشد ({config_path}). ابتدا دستور `python3 masque_finder.py register` را اجرا کنید."
    )


async def _execute_scan(args: argparse.Namespace, acc: WarpMasqueAccount) -> List[TunnelTestResult]:
    # Transports
    if args.mode == "auto":
        transports = ["h2", "h3"] if not HAS_AIOQUIC else ["h3", "h2"]
    else:
        transports = [args.mode]

    # SNIs
    if args.sni:
        snis = [s.strip() for s in args.sni.split(",") if s.strip()]
    else:
        snis = load_lines_file(args.sni_file)

    # Endpoints
    if args.endpoints:
        raw_eps = [e.strip() for e in args.endpoints.split(",") if e.strip()]
    else:
        raw_eps = [acc.endpoint_h2_v4 or DEFAULT_H2_ENDPOINT, acc.endpoint_v4 or DEFAULT_H3_ENDPOINT]
        if Path(args.endpoints_file).exists():
            raw_eps.extend(load_lines_file(args.endpoints_file))
    endpoints = expand_endpoints(raw_eps, max_per_cidr=args.per_cidr)[: args.max_endpoints]

    # Ports
    ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]

    print(
        f"{B}شروع اسکن عمیق تونل واقعی MASQUE:{N}\n"
        f"  پروتکل‌ها: {', '.join(t.upper() for t in transports)} | "
        f"تعداد Endpoint: {len(endpoints)} | پورت‌ها: {ports} | تعداد SNI: {len(snis)} | "
        f"همزمانی: {args.concurrency}\n"
    )

    cfg = ScanConfig(
        transports=transports,
        endpoints=endpoints,
        ports=ports,
        snis=snis,
        concurrency=args.concurrency,
        icmp_count=args.icmp_count,
        verify_dns=not args.no_dns,
        verify_pin=not args.insecure,
        timeout=args.timeout,
        stop_after_verified=args.stop_after,
    )
    return await run_masque_scan(acc, cfg, on_result=print_result_row)


def cmd_scan(args: argparse.Namespace) -> int:
    banner()
    try:
        acc = _load_or_register_account(Path(args.config), auto_register=args.auto_register)
    except Exception as exc:
        print(f"{R}✘ {exc}{N}")
        return 1

    results = asyncio.run(_execute_scan(args, acc))
    if not results:
        print(f"{R}هیچ نتیجه‌ای تولید نشد.{N}")
        return 1

    print_summary_table(results)
    exported = export_all_artifacts(acc, results, args.out_dir, socks_port=args.socks_port)
    verified = [r for r in results if r.is_working]

    print(f"\n{B}{G}✔ فایل‌های خروجی در مسیر {args.out_dir} ذخیره شدند:{N}")
    for k, p in exported.items():
        print(f"  - {k:15s}: {p}")

    if verified:
        best = verified[0]
        print(f"\n{B}{C}بهترین تونل واقعی تاییدشده:{N}")
        print(f"  {G}{best.transport.upper()} | {best.endpoint}:{best.port} | SNI={best.sni} | RTT={best.tunnel_rtt_avg_ms}ms | Loss={best.packet_loss_pct}%{N}")
        print(f"\n{B}دستور اجرای مستقیم با usque:{N}")
        print(f"  {build_usque_command(str(exported['usque_config']), best, socks_port=args.socks_port)}")
        if args.connect:
            print(f"\n{C}راه‌اندازی خودکار تونل با قابلیت سوییچ خودکار (Auto-Failover)...{N}")
            mgr = MasqueFailoverManager(
                account=acc,
                candidates=verified,
                work_dir=args.out_dir,
                socks_port=args.socks_port,
                health_interval=args.health_interval,
            )
            try:
                asyncio.run(mgr.start())
            except KeyboardInterrupt:
                mgr.stop()
                print(f"\n{Y}تونل توسط کاربر متوقف شد.{N}")
        return 0

    print(f"\n{Y}⚠ هیچ SNI با تونل کامل تایید نشد. پیشنهادها:{N}")
    print("  1) حالت --mode h2 (عبور از TCP/443) را امتحان کنید.")
    print("  2) پورت‌های جایگزین را اضافه کنید: --ports 443,8443,2053,2083")
    print("  3) فایل wordlists/sni_candidates.txt را با دامنه‌های مجاز شبکه خودتان تکمیل کنید.")
    return 2


def cmd_connect(args: argparse.Namespace) -> int:
    banner()
    try:
        acc = _load_or_register_account(Path(args.config), auto_register=False)
    except Exception as exc:
        print(f"{R}✘ {exc}{N}")
        return 1

    res_file = Path(args.results)
    if not res_file.exists():
        print(f"{R}✘ فایل نتایج اسکن پیدا نشد: {res_file}. ابتدا دستور scan را اجرا کنید.{N}")
        return 1

    raw = json.loads(res_file.read_text(encoding="utf-8"))
    candidates = [TunnelTestResult(**item) for item in raw if item.get("stage_reached") == "tunnel_verified"]
    if not candidates:
        candidates = [TunnelTestResult(**item) for item in raw if item.get("stage_reached") in ("connect_ok", "tls_ok")]
    if not candidates:
        print(f"{R}✘ هیچ کاندیدای سالمی در {res_file} وجود ندارد.{N}")
        return 1

    mgr = MasqueFailoverManager(
        account=acc,
        candidates=candidates,
        work_dir=args.out_dir,
        socks_port=args.socks_port,
        health_interval=args.health_interval,
    )
    try:
        asyncio.run(mgr.start())
    except KeyboardInterrupt:
        mgr.stop()
        print(f"\n{Y}تونل توسط کاربر متوقف شد.{N}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="masque_finder.py",
        description="MASQUE Real-Tunnel SNI Finder & Auto-Failover Engine (H3/QUIC + H2/TCP)",
    )
    sub = p.add_subparsers(dest="command")

    # doctor
    sp_doc = sub.add_parser("doctor", help="بررسی وضعیت محیط، پروتکل‌های H2/H3 و باینری usque")
    sp_doc.set_defaults(func=cmd_doctor)

    # register
    sp_reg = sub.add_parser("register", help="ثبت‌نام اکانت جدید Cloudflare WARP MASQUE")
    sp_reg.add_argument("-c", "--config", default=str(DEFAULT_CONFIG), help="مسیر ذخیره فایل config.json")
    sp_reg.add_argument("-n", "--name", default="MASQUE-Finder", help="نام دستگاه")
    sp_reg.add_argument("--jwt", default=None, help="توکن Zero Trust JWT (اختیاری)")
    sp_reg.set_defaults(func=cmd_register)

    # scan (and auto-connect)
    sp_scan = sub.add_parser("scan", help="اسکن عمیق SNI و Endpoint با تست واقعی تونل")
    sp_scan.add_argument("-c", "--config", default=str(DEFAULT_CONFIG), help="مسیر فایل اکانت WARP")
    sp_scan.add_argument("--auto-register", action="store_true", help="ثبت‌نام خودکار اگر اکانت موجود نبود")
    sp_scan.add_argument("-m", "--mode", choices=["auto", "h2", "h3"], default="auto", help="پروتکل تست (auto/h2/h3)")
    sp_scan.add_argument("--sni", default=None, help="لیست SNI با کاما (مثلا www.apple.com,cloudflare.com)")
    sp_scan.add_argument("--sni-file", default=str(DEFAULT_SNI_FILE), help="فایل لیست SNI")
    sp_scan.add_argument("--endpoints", default=None, help="لیست IP یا CIDR با کاما")
    sp_scan.add_argument("--endpoints-file", default=str(DEFAULT_EP_FILE), help="فایل لیست Endpointهای WARP")
    sp_scan.add_argument("--per-cidr", type=int, default=2, help="تعداد IP تصادفی از هر رنج CIDR")
    sp_scan.add_argument("--max-endpoints", type=int, default=6, help="حداکثر تعداد Endpoint در هر اسکن")
    sp_scan.add_argument("--ports", default="443", help="پورت‌ها با کاما (مثلا 443,8443,2053)")
    sp_scan.add_argument("--concurrency", type=int, default=8, help="تعداد تست همزمان")
    sp_scan.add_argument("--icmp-count", type=int, default=3, help="تعداد بسته ICMP واقعی داخل تونل")
    sp_scan.add_argument("--no-dns", action="store_true", help="غیرفعال‌سازی تست DNS داخل تونل")
    sp_scan.add_argument("--insecure", action="store_true", help="رد کردن بررسی SPKI Pin (پیشنهاد نمی‌شود)")
    sp_scan.add_argument("--timeout", type=float, default=5.0, help="تایم‌اوت هر تست (ثانیه)")
    sp_scan.add_argument("--stop-after", type=int, default=0, help="توقف سریع پس از یافتن N تونل سالم (0=همه)")
    sp_scan.add_argument("-o", "--out-dir", default=str(DEFAULT_OUT_DIR), help="پوشه ذخیره خروجی‌ها")
    sp_scan.add_argument("--connect", action="store_true", help="اتصال خودکار به بهترین تونل پس از پایان اسکن")
    sp_scan.add_argument("--socks-port", type=int, default=1080, help="پورت پروکسی محلی SOCKS5")
    sp_scan.add_argument("--health-interval", type=float, default=15.0, help="بازه چک سلامت تونل (ثانیه)")
    sp_scan.set_defaults(func=cmd_scan)

    # connect
    sp_con = sub.add_parser("connect", help="اتصال و پایش خودکار (Auto-Failover) از روی نتایج اسکن قبلی")
    sp_con.add_argument("-c", "--config", default=str(DEFAULT_CONFIG), help="مسیر فایل اکانت WARP")
    sp_con.add_argument("-r", "--results", default=str(DEFAULT_OUT_DIR / "scan_results.json"), help="فایل scan_results.json")
    sp_con.add_argument("-o", "--out-dir", default=str(DEFAULT_OUT_DIR), help="پوشه کاری")
    sp_con.add_argument("--socks-port", type=int, default=1080, help="پورت پروکسی SOCKS5")
    sp_con.add_argument("--health-interval", type=float, default=15.0, help="بازه پایش سلامت (ثانیه)")
    sp_con.set_defaults(func=cmd_connect)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
