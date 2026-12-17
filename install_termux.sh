#!/usr/bin/env bash
set -euo pipefail

echo "============================================================"
echo "  نصب خودکار MASQUE Real-Tunnel SNI Finder (Termux / Linux)"
echo "============================================================"

if [ -n "${TERMUX_VERSION:-}" ]; then
    echo "[*] محیط Termux شناسایی شد؛ در حال نصب پکیج‌های پایه..."
    pkg update -y
    pkg install -y python python-cryptography openssl curl unzip
    pip install --no-cache-dir h2
else
    echo "[*] محیط Linux شناسایی شد؛ در حال نصب وابستگی‌های پایتون..."
    python3 -m pip install --upgrade pip >/dev/null 2>&1 || true
    python3 -m pip install --no-cache-dir cryptography h2
fi

echo ""
echo "[*] بررسی نصب باینری usque (برای ایجاد پروکسی کامل SOCKS5/HTTP روی 127.0.0.1:1080)..."
if command -v usque >/dev/null 2>&1 || [ -f "./usque" ]; then
    echo "[OK] باینری usque از قبل موجود است."
else
    ARCH=$(uname -m)
    case "$ARCH" in
        aarch64|arm64) USQUE_ARCH="linux_arm64" ;;
        x86_64|amd64)  USQUE_ARCH="linux_amd64" ;;
        armv7l|armhf)  USQUE_ARCH="linux_armv7" ;;
        *)             USQUE_ARCH="" ;;
    esac

    if [ -n "$USQUE_ARCH" ]; then
        echo "[*] در حال دریافت آخرین نسخه usque برای معماری ${USQUE_ARCH}..."
        DL_URL=$(curl -fsSL "https://api.github.com/repos/Diniboy1123/usque/releases/latest" \
            | grep -oE "https://[^\"]+${USQUE_ARCH}[^\"]*\.zip" | head -n 1 || true)
        if [ -n "$DL_URL" ]; then
            curl -fsSL "$DL_URL" -o /tmp/usque_release.zip
            unzip -o /tmp/usque_release.zip -d /tmp/usque_extract >/dev/null
            BIN_PATH=$(find /tmp/usque_extract -type f -name "usque" | head -n 1)
            if [ -n "$BIN_PATH" ]; then
                cp "$BIN_PATH" ./usque
                chmod +x ./usque
                echo "[OK] باینری usque با موفقیت در ./usque نصب شد."
            fi
            rm -rf /tmp/usque_release.zip /tmp/usque_extract
        else
            echo "[WARN] دانلود خودکار usque ممکن نشد (می‌توانید بعداً دستی از GitHub Diniboy1123/usque دانلود کنید)."
        fi
    fi
fi

echo ""
echo "[✔] نصب کامل شد! برای شروع این دستورات را اجرا کنید:"
echo "    python3 masque_finder.py doctor"
echo "    python3 masque_finder.py register"
echo "    python3 masque_finder.py scan --mode auto --connect"
