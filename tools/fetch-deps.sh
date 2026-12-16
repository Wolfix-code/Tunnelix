#!/usr/bin/env bash
# Downloads the two third-party binaries that are NOT stored in the source tree:
#   android/app/libs/libv2ray.aar                  (AndroidLibXrayLite = Xray-core for Android)
#   desktop/Tunnelix.Desktop/Native/xray/xray.exe.gz        (official Xray-core for Windows x64, gzipped, embedded in the exe)
#   desktop/Tunnelix.Desktop/Native/xray/linux-x64/xray      (official Xray-core for Linux, shipped in the .deb/.rpm/AppImage)
#   desktop/Tunnelix.Desktop/Native/xray/linux-arm64/xray
#   desktop/Tunnelix.Desktop/Native/xray/macos-x64/xray     (official Xray-core for macOS, copied into Tunnelix.app)
#   desktop/Tunnelix.Desktop/Native/xray/macos-arm64/xray
# Usage: bash tools/fetch-deps.sh [android] [windows] [linux] [macos]   (no argument = all; FORCE=1 to re-download)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
XRAY_VER=v26.11.9
# AndroidLibXrayLite has its own releases (same Xray-core, plus library fixes) – v26.12.11 fixes the real-delay probe
AAR_VER=v26.12.11
AAR_URL="https://github.com/2dust/AndroidLibXrayLite/releases/download/$AAR_VER/libv2ray.aar"
AAR_SHA=228e169a49c44a7f49474c8eff900201c035f2e1abe16088dfeeaee491544d20
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/$XRAY_VER/Xray-windows-64.zip"
XRAY_SHA=1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185
XRAY_LINUX_X64_SHA=e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d
XRAY_LINUX_ARM64_SHA=c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a
XRAY_MAC_X64_SHA=e0421c5877c4819f672b5bc56e553502a4e14efcc17ec88691240a5d7f52cc31
XRAY_MAC_ARM64_SHA=1b2d5ebe3a4c332203db24b81a052c6d6688a7f80705090f031b7416013ee1b2
WANT="${*:-android windows linux macos}"
want() { [[ " $WANT " == *" $1 "* ]]; }

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

AAR="$ROOT/android/app/libs/libv2ray.aar"
if ! want android; then :; elif [ -f "$AAR" ] && [ -z "${FORCE:-}" ]; then echo "[=] libv2ray.aar already present"; else
  echo "[*] Downloading libv2ray.aar ($AAR_VER)"
  mkdir -p "$(dirname "$AAR")"
  curl -fL --retry 3 -o "$TMP/libv2ray.aar" "$AAR_URL"
  [ "$(sha "$TMP/libv2ray.aar")" = "$AAR_SHA" ] || { echo "[!] SHA-256 mismatch for libv2ray.aar"; exit 1; }
  mv "$TMP/libv2ray.aar" "$AAR"
fi

XDIR="$ROOT/desktop/Tunnelix.Desktop/Native/xray"
XGZ="$XDIR/xray.exe.gz"
if ! want windows; then :; elif [ -f "$XGZ" ] && [ -z "${FORCE:-}" ]; then echo "[=] xray.exe.gz already present"; else
  echo "[*] Downloading Xray-windows-64.zip ($XRAY_VER)"
  mkdir -p "$(dirname "$XGZ")"
  curl -fL --retry 3 -o "$TMP/x.zip" "$XRAY_URL"
  unzip -o -q "$TMP/x.zip" xray.exe -d "$TMP"
  [ "$(sha "$TMP/xray.exe")" = "$XRAY_SHA" ] || { echo "[!] SHA-256 mismatch for xray.exe"; exit 1; }
  gzip -9 -n -c "$TMP/xray.exe" > "$XGZ"
fi
linux_xray() {   # $1 = x64|arm64  $2 = release asset  $3 = sha256  [$4 = folder prefix, default linux]
  local out="$XDIR/${4:-linux}-$1/xray"
  if [ -f "$out" ] && [ -z "${FORCE:-}" ]; then echo "[=] xray ${4:-linux}-$1 already present"; return; fi
  echo "[*] Downloading Xray-$2.zip ($XRAY_VER)"
  mkdir -p "$(dirname "$out")" "$TMP/$1"
  curl -fL --retry 3 -o "$TMP/$1.zip" "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VER/Xray-$2.zip"
  unzip -o -q "$TMP/$1.zip" xray -d "$TMP/$1"
  [ "$(sha "$TMP/$1/xray")" = "$3" ] || { echo "[!] SHA-256 mismatch for xray ${4:-linux}-$1"; exit 1; }
  install -m 755 "$TMP/$1/xray" "$out"
}
if want linux; then
  linux_xray x64 linux-64 "$XRAY_LINUX_X64_SHA"
  linux_xray arm64 linux-arm64-v8a "$XRAY_LINUX_ARM64_SHA"
fi
if want macos; then
  linux_xray x64 macos-64 "$XRAY_MAC_X64_SHA" macos
  linux_xray arm64 macos-arm64-v8a "$XRAY_MAC_ARM64_SHA" macos
fi
echo "[+] Dependencies ready"
