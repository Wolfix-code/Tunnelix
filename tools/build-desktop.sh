#!/usr/bin/env bash
# Builds every desktop artifact into ./dist:
#   Tunnelix-<ver>-windows-x64.exe   (single file, asks for admin, Xray + Wintun embedded)
#   tunnelix_<ver>_amd64.deb / _arm64.deb, tunnelix-<ver>-1.x86_64.rpm / .aarch64.rpm,
#   Tunnelix-<ver>-x86_64.AppImage / -aarch64.AppImage, tunnelix-<ver>-1-x86_64.pkg.tar.zst / -aarch64 (Arch)
#   Tunnelix-<ver>-macos-x64.dmg / -arm64.dmg   (only on a Mac: macos-x64 / macos-arm64)
# Usage: bash tools/build-desktop.sh [windows] [linux-x64] [linux-arm64] [macos-x64] [macos-arm64]
#        (no argument = windows + both Linux architectures)
# Needs the .NET 10 SDK (https://dotnet.microsoft.com/download/dotnet/10.0); rpmbuild for the .rpm files.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WANT="${*:-windows linux-x64 linux-arm64}"
want() { [[ " $WANT " == *" $1 "* ]]; }
VER=$(grep -oE '<Version>[^<]+' "$ROOT/desktop/Directory.Build.props" | cut -d'>' -f2)
bash "$ROOT/tools/fetch-deps.sh" windows linux $(want macos-x64 || want macos-arm64 && echo macos)
mkdir -p "$ROOT/dist"
if want windows; then
  echo "== Windows x64 $VER =="
  OUT="$(mktemp -d)"
  dotnet publish "$ROOT/desktop/Tunnelix.Desktop/Tunnelix.Desktop.csproj" -c Release -r win-x64 --self-contained \
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
    -p:DebugType=none -nologo -v q -o "$OUT"
  cp "$OUT/Tunnelix.exe" "$ROOT/dist/Tunnelix-$VER-windows-x64.exe"; rm -rf "$OUT"
  echo "[+] $ROOT/dist/Tunnelix-$VER-windows-x64.exe"
fi
want linux-x64   && bash "$ROOT/tools/package-linux.sh" x64
want linux-arm64 && bash "$ROOT/tools/package-linux.sh" arm64
want macos-x64   && bash "$ROOT/tools/package-macos.sh" x64
want macos-arm64 && bash "$ROOT/tools/package-macos.sh" arm64
ls -la "$ROOT/dist"
