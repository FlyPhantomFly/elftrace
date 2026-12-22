#!/bin/sh
# Builds tests/fixtures/native_methods.dex: Java `native` methods for the
# exports of jni_sample.so. Needs a JDK and the Android build tools.
set -eu
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-$HOME/Android/Sdk}
D8=$(ls "$SDK"/build-tools/*/d8 | sort -V | tail -1)
OUT=$(mktemp -d)
trap 'rm -r "$OUT"' EXIT
javac --release 11 -d "$OUT" probe.java
"$D8" --min-api 24 --output "$OUT" "$OUT/elftrace/probe.class"
cp "$OUT/classes.dex" ../fixtures/native_methods.dex
