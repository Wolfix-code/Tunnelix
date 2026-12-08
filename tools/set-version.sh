#!/usr/bin/env bash
# Sets the app version everywhere (desktop Directory.Build.props + Android versionName) and bumps Android versionCode by 1.
# Usage: bash tools/set-version.sh 1.6.0
set -euo pipefail
V="${1:?usage: set-version.sh 1.6.0}"; [[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Version must look like 1.6.0"; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CS="$ROOT/desktop/Directory.Build.props"; GR="$ROOT/android/app/build.gradle.kts"
sed -i.bak -E "s#<Version>[^<]*</Version>#<Version>$V</Version>#" "$CS" && rm -f "$CS.bak"
CODE=$(( $(grep -oE 'versionCode *= *[0-9]+' "$GR" | grep -oE '[0-9]+$') + 1 ))
sed -i.bak -E "s#versionCode *= *[0-9]+#versionCode = $CODE#; s#versionName *= *\"[^\"]*\"#versionName = \"$V\"#" "$GR" && rm -f "$GR.bak"
echo "[+] Version $V  (Android versionCode $CODE)"
