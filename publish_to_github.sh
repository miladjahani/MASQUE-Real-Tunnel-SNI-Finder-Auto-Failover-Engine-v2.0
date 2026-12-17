#!/usr/bin/env bash
set -euo pipefail

REPO_NAME="${1:-masque-sni-finder}"
VISIBILITY="${2:-public}" # public or private

echo "============================================================"
echo "  انتشار خودکار پروژه روی GitHub (Termux / Linux)"
echo "============================================================"

if [ ! -d ".git" ]; then
    git init -b main
fi

if [ -z "$(git config user.name || true)" ]; then
    read -rp "نام شما برای Git (مثلا Milad Jahani): " GIT_NAME
    git config user.name "$GIT_NAME"
fi
if [ -z "$(git config user.email || true)" ]; then
    read -rp "ایمیل Git شما: " GIT_EMAIL
    git config user.email "$GIT_EMAIL"
fi

git add -A
if ! git diff --cached --quiet; then
    git commit -m "feat: release MASQUE Real-Tunnel SNI Finder v2.0.0"
fi

if command -v gh >/dev/null 2>&1; then
    echo "[*] ابزار gh شناسایی شد؛ بررسی احراز هویت..."
    if ! gh auth status >/dev/null 2>&1; then
        gh auth login
    fi
    if git remote get-url origin >/dev/null 2>&1; then
        git push -u origin main
    else
        gh repo create "$REPO_NAME" --"$VISIBILITY" --source=. --remote=origin --push \
            --description "Real-Tunnel Cloudflare WARP MASQUE SNI Finder (H3/QUIC + H2/TCP) with Auto-Failover"
    fi
else
    echo "[*] ابزار gh نصب نیست؛ انتشار از طریق HTTPS (نام کاربری + Personal Access Token):"
    read -rp "نام کاربری GitHub شما: " GH_USER
    read -rsp "توکن GitHub (PAT با دسترسی repo): " GH_TOKEN
    echo ""
    curl -fsSL -X POST \
        -H "Authorization: Bearer ${GH_TOKEN}" \
        -H "Accept: application/vnd.github+json" \
        https://api.github.com/user/repos \
        -d "{\"name\":\"${REPO_NAME}\",\"private\":$([ "$VISIBILITY" = "private" ] && echo true || echo false),\"description\":\"Real-Tunnel Cloudflare WARP MASQUE SNI Finder (H3/QUIC + H2/TCP) with Auto-Failover\"}" \
        >/dev/null || true

    git remote remove origin >/dev/null 2>&1 || true
    git remote add origin "https://github.com/${GH_USER}/${REPO_NAME}.git"
    git push -u "https://${GH_USER}:${GH_TOKEN}@github.com/${GH_USER}/${REPO_NAME}.git" main
fi

git tag -f v2.0.0
git push origin v2.0.0 --force 2>/dev/null || true

echo ""
echo "[✔] پروژه با موفقیت روی GitHub منتشر شد و ریلیز v2.0.0 توسط GitHub Actions ساخته می‌شود!"
