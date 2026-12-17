# MASQUE Real-Tunnel SNI Finder & Auto-Failover Engine (v2.0)

ابزار تخصصی و عمیق برای **پیدا کردن SNI و Endpointهای واقعی تونل Cloudflare WARP MASQUE (RFC 9484 Connect-IP)** با **تایید ترافیک واقعی درون تونل** و **اتصال خودکار ضدقطعی (Auto-Failover)** — بهینه‌سازی‌شده برای **Termux (اندروید)** و **Linux**.

---

## چرا این ابزار با SNI اسکنرهای معمولی فرق دارد؟

اسکنرهای ساده فقط TLS Handshake را چک می‌کنند و در شبکه‌های دارای DPI (که اتصال را بعد از TLS یا در لایه HTTP/2-QUIC مسدود یا Blackhole می‌کنند) **خطای مثبت کاذب** می‌دهند. این ابزار هر کاندیدای `(Transport, Endpoint, Port, SNI)` را در **۳ مرحله واقعی** می‌سنجد:

1. **مرحله ۱ (TLS 1.3 + mTLS + SPKI Pinning):** اتصال با SNI دلخواه و گواهی کلاینت ECDSA P-256 اکانت WARP، به همراه تطبیق دقیق هش `SPKI SHA-256` کلید عمومی سرور کلودفلر (تشخیص فوری گواهی جعلی/MITM).
2. **مرحله ۲ (MASQUE Extended CONNECT واقعی):** ارسال درخواست واقعی `CONNECT` با پروتکل `cf-connect-ip` و هدرهای کلودفلر (`cloudflareaccess.com`) روی **HTTP/2 (TCP:443)** و **HTTP/3 (QUIC UDP:443)** و تایید پاسخ `200 OK`.
3. **مرحله ۳ (اثبات عبور بسته واقعی لایه ۳ داخل تونل):** ساخت و ارسال بسته واقعی **IPv4 ICMP Echo** به `1.1.1.1` و **IPv4 UDP DNS Query** به `1.1.1.1:53` داخل کپسول‌های RFC 9297 / QUIC Datagram و اندازه‌گیری دقیق **Tunnel RTT، Packet Loss و Jitter**.

---

## نصب سریع در Termux یا Linux

```bash
unzip masque_sni_finder.zip
cd masque_sni_finder
bash install_termux.sh
```

بررسی وضعیت محیط:

```bash
python3 masque_finder.py doctor
```

---

## راهنمای اجرا (قدم‌به‌قدم)

### ۱. ثبت‌نام خودکار اکانت WARP MASQUE
یک‌بار اجرا کنید تا کلید ECDSA P-256 ساخته و روی Cloudflare ثبت شود (`warp_masque_account.json` کاملاً سازگار با `usque`):

```bash
python3 masque_finder.py register
```
*(اگر از قبل فایل `config.json` از `usque` دارید، کافیست با `-c /path/to/config.json` به دستور اسکن بدهید.)*

### ۲. اسکن عمیق SNI + Endpoint (هم‌زمان روی H3/QUIC و H2/TCP)
```bash
python3 masque_finder.py scan --mode auto --ports 443,8443,2053 --concurrency 8
```

- اگر روی شبکه شما **UDP/QUIC کاملاً بسته است**، مستقیم حالت TCP/HTTP2 را بزنید (شبیه ترافیک عادی HTTPS):
```bash
python3 masque_finder.py scan --mode h2 --ports 443,8443 --stop-after 5
```

- اگر می‌خواهید **بلافاصله بعد از پیدا شدن بهترین SNI به تونل واقعی وصل شود** و در صورت قطعی به‌صورت خودکار SNI/Endpoint/پروتکل را سوییچ کند:
```bash
python3 masque_finder.py scan --mode auto --connect --socks-port 1080
```

### ۳. اتصال مجدد با Auto-Failover از روی نتایج ذخیره شده
```bash
python3 masque_finder.py connect --socks-port 1080 --health-interval 15
```

---

## خروجی‌های خودکار (`output/`)

پس از هر اسکن، ابزار به‌صورت خودکار فایل‌های زیر را آماده می‌کند:
- `output/singbox_masque.json`: کانفیگ کامل و آماده ایمپورت در **Husi / NekoBox / sing-box** (شامل کلید و گواهی PEM کلاینت، هش SPKI Pin و بهترین SNI/Endpoint).
- `output/usque_config.json` + `output/run_best_tunnel.sh`: کانفیگ و اسکریپت اجرای مستقیم `usque socks` روی پورت `127.0.0.1:1080`.
- `output/scan_results.json` و `output/scan_results.csv`: گزارش کامل رتبه‌بندی‌شده با امتیاز، RTT، درصد افت بسته و وضعیت DNS.

---

## ساختار پروژه

- `masque_finder.py`: رابط خط فرمان فارسی (`doctor`, `register`, `scan`, `connect`)
- `core/warp_api.py`: ثبت‌نام واقعی WARP، ثبت کلید MASQUE ECDSA P-256، ساخت گواهی mTLS و SPKI Pin
- `core/packets.py`: پیاده‌سازی RFC 9000 Varint، کپسول RFC 9297/9484 و بسته‌های واقعی IPv4/ICMP/UDP/DNS
- `core/h2_masque.py`: موتور کامل تونل MASQUE روی HTTP/2 (TCP) برای عبور از فیلترینگ UDP
- `core/h3_masque.py` و `core/quic_probe.py`: موتور کامل تونل MASQUE روی HTTP/3 (QUIC) + پروب QUIC v1 بدون نیاز به کامپایل C
- `core/scanner.py`: اسکنر موازی با بسط رنج CIDR و امتیازدهی دقیق
- `core/tunnel_manager.py`: واچ‌داگ اتصال واقعی (`usque` SOCKS5 + Native Python H2) با سوییچ خودکار
- `core/exporters.py`: خروجی‌گیری برای `usque`، `sing-box/Husi`، JSON و CSV
- `tests/test_protocol.py`: تست‌های خودکار پروتکل و سرور شبیه‌ساز محلی MASQUE H2
