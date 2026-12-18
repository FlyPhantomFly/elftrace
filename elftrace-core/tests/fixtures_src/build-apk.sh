#!/usr/bin/env bash
# Builds tests/fixtures/sample.apk, the small package the MCP output-schema
# tests run the apk_* tools on: a compiled manifest (launcher and deep-link
# activity, exported service, provider), a resource table with two strings, a
# 48x48 launcher icon, classes.dex (fixtures/sample.dex) and one arm64 library
# (fixtures/jni_sample.so). Unsigned on purpose. Needs aapt2 and an
# android.jar from the Android SDK.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
FIX=$HERE/../fixtures
SDK=${ANDROID_HOME:-$HOME/Android/Sdk}
AAPT2=$(ls -d "$SDK"/build-tools/*/aapt2 | sort -V | tail -1)
JAR=$(ls -d "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
"$AAPT2" compile --dir "$HERE/sample_apk/res" -o "$WORK/res.zip"
"$AAPT2" link -I "$JAR" --manifest "$HERE/sample_apk/AndroidManifest.xml" \
  -o "$WORK/app.apk" "$WORK/res.zip"
mkdir -p "$WORK/add/lib/arm64-v8a"
cp "$FIX/sample.dex" "$WORK/add/classes.dex"
cp "$FIX/jni_sample.so" "$WORK/add/lib/arm64-v8a/libjni_sample.so"
(cd "$WORK/add" && zip -q -X "$WORK/app.apk" classes.dex && zip -q -X -0 "$WORK/app.apk" lib/arm64-v8a/libjni_sample.so)
cp "$WORK/app.apk" "$FIX/sample.apk"
echo "wrote $FIX/sample.apk"
