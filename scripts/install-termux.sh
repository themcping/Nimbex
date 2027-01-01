#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

# Nimbex One-Line Termux Installer for Android
# Usage:
#   REPO="youruser/nimbex" bash scripts/install-termux.sh
# Or install a local downloaded binary:
#   bash scripts/install-termux.sh ./nimbex-termux-arm64

PREFIX_DIR="${PREFIX:-/data/data/com.termux/files/usr}"
TARGET_BIN="${PREFIX_DIR}/bin/nimbex"

if [ $# -ge 1 ] && [ -f "$1" ]; then
  cp "$1" "$TARGET_BIN"
  chmod +x "$TARGET_BIN"
  echo "Installed local binary to ${TARGET_BIN}"
else
  REPO="${REPO:-}"
  if [ -z "$REPO" ]; then
    echo "Usage:"
    echo "  1) From GitHub Release: REPO=owner/nimbex bash install-termux.sh"
    echo "  2) From local file:     bash install-termux.sh ./nimbex-termux-arm64"
    exit 1
  fi

  ARCH="$(uname -m)"
  case "$ARCH" in
    aarch64|arm64) ASSET="nimbex-termux-arm64" ;;
    armv7l|armv8l|arm) ASSET="nimbex-termux-arm" ;;
    x86_64|amd64) ASSET="nimbex-linux-amd64" ;;
    *)
      echo "Unsupported architecture: $ARCH"
      exit 1
      ;;
  esac

  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
  echo "Downloading ${URL}..."
  curl -fsSL "$URL" -o "$TARGET_BIN"
  chmod +x "$TARGET_BIN"
  echo "Installed ${ASSET} -> ${TARGET_BIN}"
fi

echo ""
echo "Nimbex is ready on Termux!"
echo "Quick start:"
echo "  1. nimbex init"
echo "  2. Edit nimbex.json with your Apps Script /exec URL"
echo "  3. nimbex up    (auto-acquires termux-wake-lock + opens mobile TUI)"
echo ""
echo "Android apps:"
echo "  - Telegram: Settings -> Data & Storage -> Proxy -> SOCKS5 127.0.0.1:1080"
echo "  - v2rayNG / NekoBox: Add SOCKS5 outbound 127.0.0.1:1080"
echo "  - HTTPS browsers: run 'nimbex ca install' to export nimbex-ca.crt to Downloads"
