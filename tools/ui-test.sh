#!/usr/bin/env bash
# Headless (Skia) UI test + screenshots for the Avalonia desktop app.
# Usage: bash tools/ui-test.sh [output-dir]   (default: desktop/review/shots)
set -euo pipefail
cd "$(dirname "$0")/../desktop"
OUT="${1:-$PWD/review/shots}"
dotnet build Tunnelix.UiTests -c Debug -nologo -v q
dotnet Tunnelix.UiTests/bin/Debug/net10.0/Tunnelix.UiTests.dll "$OUT"
