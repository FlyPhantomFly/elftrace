#!/usr/bin/env bash
# Builds the manifest-switch fixtures: a small app with no xml resources and
# no networkSecurityConfig, one with an existing network_security_config, one
# with an unrelated res/xml entry, and one with offset16/compact resource
# entries. Unsigned on purpose. Needs aapt2 and an android.jar from the SDK.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
FIX=$HERE/../fixtures
SRC=$HERE/manifest_nsc
SDK=${ANDROID_HOME:-$HOME/Android/Sdk}
AAPT2=$(ls -d "$SDK"/build-tools/*/aapt2 | sort -V | tail -1)
JAR=$(ls -d "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

build() {
  local src=$1 out=$2 flat
  shift 2
  flat="$WORK/$(basename "$src")-res.zip"
  if [ -n "$(find "$src/res" -type f)" ]; then
    "$AAPT2" compile --dir "$src/res" -o "$flat"
  fi
  if [ -f "$flat" ]; then
    "$AAPT2" link -I "$JAR" --manifest "$src/AndroidManifest.xml" -o "$WORK/$out" "$flat" "$@"
  else
    "$AAPT2" link -I "$JAR" --manifest "$src/AndroidManifest.xml" -o "$WORK/$out" "$@"
  fi
  cp "$WORK/$out" "$FIX/$out"
  echo "wrote $FIX/$out"
}

build "$SRC/plain" manifest_nsc_plain.apk
build "$SRC/withnsc" manifest_nsc_existing.apk
build "$SRC/withxml" manifest_nsc_withxml.apk
build "$SRC/compact" manifest_nsc_compact.apk --enable-compact-entries
