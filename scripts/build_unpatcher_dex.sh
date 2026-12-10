#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAVA_SRC="$SCRIPT_DIR/java/Unpatcher.java"
BUILD="$SCRIPT_DIR/java/build"
DEXOUT="$SCRIPT_DIR/java/dexout"
MODULE_DIR="$SCRIPT_DIR/../module"

rm -rf "$BUILD" "$DEXOUT"
mkdir -p "$BUILD" "$DEXOUT"

javac -d "$BUILD" "$JAVA_SRC"

D8="${D8:-/opt/android-sdk/cmdline-tools/latest/bin/d8}"
if [ ! -x "$D8" ]; then
  D8="$(find /opt/android-sdk -name d8 -type f 2>/dev/null | head -1)"
fi
if [ -z "$D8" ] || [ ! -x "$D8" ]; then
  echo "ERROR: d8 not found (set D8=... or install Android SDK build-tools)" >&2
  exit 1
fi

"$D8" --release --min-api 26 --output "$DEXOUT" "$BUILD"/*.class
cp "$DEXOUT/classes.dex" "$MODULE_DIR/unpatcher.dex"
echo "Built $MODULE_DIR/unpatcher.dex ($(wc -c < "$MODULE_DIR/unpatcher.dex") bytes)"
