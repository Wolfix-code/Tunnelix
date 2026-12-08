#!/usr/bin/env bash
# Copies the release APKs of the last Gradle build to <dest> with their public names:
#   Tunnelix-<ver>-android-arm64-v8a.apk / -armeabi-v7a.apk / -universal.apk      (signed with your key)
#   Tunnelix-<ver>-android-<abi>-unsigned.apk                                      (no key configured)
# Usage: bash tools/collect-apks.sh [dest]   (default: ./release)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${1:-$ROOT/release}"; mkdir -p "$DEST"
VER=$(grep -oE 'versionName *= *"[^"]+"' "$ROOT/android/app/build.gradle.kts" | cut -d'"' -f2)
n=0
for f in "$ROOT"/android/app/build/outputs/apk/release/app-*-release*.apk; do
  [ -f "$f" ] || continue
  b=$(basename "$f"); abi=${b#app-}; abi=${abi%%-release*}
  case "$b" in *-unsigned.apk) out="Tunnelix-$VER-android-$abi-unsigned.apk" ;; *) out="Tunnelix-$VER-android-$abi.apk" ;; esac
  cp "$f" "$DEST/$out"; echo "[+] $DEST/$out"; n=$((n+1))
done
[ "$n" -gt 0 ] || { echo "[!] no APK found - run :app:assembleRelease first"; exit 1; }
