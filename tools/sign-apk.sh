#!/usr/bin/env bash
# Signs Tunnelix APKs with YOUR key (android/keystore/release.jks from tools/new-keystore.sh).
#   bash tools/sign-apk.sh                      signs every release/*-unsigned.apk
#   bash tools/sign-apk.sh <file-unsigned.apk>…  signs the given files
# Tunnelix-2.1.0-android-arm64-v8a-unsigned.apk -> Tunnelix-2.1.0-android-arm64-v8a.apk
# Needs the Android SDK build-tools (zipalign + apksigner); set ANDROID_HOME if they are not found.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROPS="$ROOT/android/keystore/keystore.properties"
[ -f "$PROPS" ] || { echo "[!] $PROPS not found - create your key first: bash tools/new-keystore.sh"; exit 1; }
prop() { grep -E "^$1=" "$PROPS" | head -1 | cut -d= -f2-; }
KS="$ROOT/android/$(prop storeFile)"; ALIAS="$(prop keyAlias)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
BT="$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -1)"
[ -n "$BT" ] && [ -x "$BT/apksigner" ] || { echo "[!] Android build-tools not found under $SDK (set ANDROID_HOME)"; exit 1; }
FILES=("$@"); [ ${#FILES[@]} -gt 0 ] || FILES=("$ROOT"/release/*-unsigned.apk)
[ -f "${FILES[0]}" ] || { echo "[!] no unsigned APK found"; exit 1; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
for IN in "${FILES[@]}"; do
  OUT="${IN%-unsigned.apk}.apk"; [ "$OUT" = "$IN" ] && OUT="${IN%.apk}-signed.apk"
  "$BT/zipalign" -f -p 4 "$IN" "$TMP/aligned.apk"
  STOREPASS="$(prop storePassword)" KEYPASS="$(prop keyPassword)" \
    "$BT/apksigner" sign --ks "$KS" --ks-key-alias "$ALIAS" --ks-pass env:STOREPASS --key-pass env:KEYPASS --out "$OUT" "$TMP/aligned.apk"
  echo "[+] Signed: $OUT"
done
"$BT/apksigner" verify --print-certs "$OUT" | grep -E "DN|SHA-256" || true
