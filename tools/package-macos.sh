#!/usr/bin/env bash
# Builds the macOS app of the desktop client for one architecture (run on a Mac):
#   dist/Tunnelix-<ver>-macos-<x64|arm64>.dmg   (Tunnelix.app + a link to /Applications)
# The app is ad-hoc signed only (no Apple Developer ID / notarisation): on first start use
# right-click → Open, or:  xattr -dr com.apple.quarantine /Applications/Tunnelix.app
# macOS builds run in proxy mode (SOCKS5 + HTTP, optional system proxy); VPN (TUN) mode is not available yet.
#
# Usage: bash tools/package-macos.sh <x64|arm64>
# Needs: macOS with Xcode command line tools (sips, iconutil, codesign, hdiutil), .NET 10 SDK,
#        the xray binaries (bash tools/fetch-deps.sh macos).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${1:-arm64}"
case "$ARCH" in x64|arm64) ;; *) echo "arch must be x64 or arm64"; exit 1 ;; esac
VER=$(grep -oE '<Version>[^<]+' "$ROOT/desktop/Directory.Build.props" | cut -d'>' -f2)
XRAY="$ROOT/desktop/Tunnelix.Desktop/Native/xray/macos-$ARCH/xray"
[ -f "$XRAY" ] || { echo "[!] $XRAY missing – run: bash tools/fetch-deps.sh macos"; exit 1; }
DIST="$ROOT/dist"; mkdir -p "$DIST"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

echo "[*] Publishing Tunnelix $VER for osx-$ARCH"
dotnet publish "$ROOT/desktop/Tunnelix.Desktop/Tunnelix.Desktop.csproj" -c Release -r "osx-$ARCH" --self-contained \
  -p:DebugType=none -p:DebugSymbols=false -nologo -v q -o "$WORK/app"

APP="$WORK/dmg/Tunnelix.app"
install -d "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp -a "$WORK/app/." "$APP/Contents/MacOS/"
install -m 755 "$XRAY" "$APP/Contents/MacOS/xray"
chmod 755 "$APP/Contents/MacOS/Tunnelix"

# icon: art/icon_1024.png → Tunnelix.icns
ICONSET="$WORK/Tunnelix.iconset"; mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$ROOT/art/icon_1024.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s * 2)) $((s * 2)) "$ROOT/art/icon_1024.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/Tunnelix.icns"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Tunnelix</string>
  <key>CFBundleDisplayName</key><string>Tunnelix</string>
  <key>CFBundleIdentifier</key><string>com.tunnelix.desktop</string>
  <key>CFBundleExecutable</key><string>Tunnelix</string>
  <key>CFBundleIconFile</key><string>Tunnelix</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>$VER</string>
  <key>CFBundleShortVersionString</key><string>$VER</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>© Wolfix · GPL-3.0-or-later</string>
</dict>
</plist>
EOF

# ad-hoc signature (required to run on Apple silicon; this is NOT a Developer ID signature)
codesign --force --deep --sign - "$APP"

ln -s /Applications "$WORK/dmg/Applications"
OUT="$DIST/Tunnelix-$VER-macos-$ARCH.dmg"
rm -f "$OUT"
hdiutil create -volname "Tunnelix $VER" -srcfolder "$WORK/dmg" -ov -format UDZO "$OUT" >/dev/null
echo "[+] $OUT"
