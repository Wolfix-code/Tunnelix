#!/usr/bin/env bash
# Builds the release APK, the Windows x64 EXE and the Linux packages (x64 + ARM64) on Linux and copies them to ./release
# Prerequisite (once):  TOOLS=$HOME/sstp-tools tools/setup-toolchains-linux.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="${TOOLS:-/var/tmp/tools}"
[ -f "$TOOLS/env.sh" ] && source "$TOOLS/env.sh"
bash "$ROOT/tools/fetch-deps.sh"
mkdir -p "$ROOT/release"
VER=$(grep -oE '<Version>[^<]+' "$ROOT/desktop/Directory.Build.props" | cut -d'>' -f2)

echo "== Android $VER =="
cd "$ROOT/android"
echo "sdk.dir=$ANDROID_HOME" > local.properties
[ -f keystore/keystore.properties ] || echo "[!] No keystore/keystore.properties -> APK signed with the DEBUG key (run tools/new-keystore.sh)"
if command -v gradle >/dev/null; then G=gradle; else G="bash ./gradlew"; fi
$G :app:assembleRelease --console=plain
if [ -f app/build/outputs/apk/release/app-release.apk ]; then cp app/build/outputs/apk/release/app-release.apk "$ROOT/release/Tunnelix-$VER-android-release.apk"
else cp app/build/outputs/apk/release/app-release-unsigned.apk "$ROOT/release/Tunnelix-$VER-android-unsigned.apk"; echo "[!] no signing key - unsigned APK (sign it with tools/sign-apk.sh)"; fi

echo "== Windows + Linux $VER =="
bash "$ROOT/tools/build-desktop.sh"
cp "$ROOT/dist/"* "$ROOT/release/"
echo "Done -> $ROOT/release"; ls -la "$ROOT/release"
