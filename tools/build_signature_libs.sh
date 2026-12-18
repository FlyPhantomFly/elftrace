#!/usr/bin/env bash
# Rebuild app/src/main/assets/signatures from the NDKs installed under
# $ANDROID_SDK_ROOT/ndk (or the directories given as arguments).
#
# For each NDK: link libc++_static.a + libc++abi.a whole into a throwaway
# arm64 shared object (so every function keeps its symbol), then run the
# build_signatures tool of elftrace-mcp on it. Output name: libcxx-ndk-rNN-arm64.sig.json
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$ROOT/app/src/main/assets/signatures
SDK=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
(cd "$ROOT/elftrace-core" && cargo build --release --bin elftrace-mcp)
MCP=${CARGO_TARGET_DIR:-$ROOT/elftrace-core/target}/release/elftrace-mcp
mkdir -p "$OUT"
NDKS=("$@")
[ ${#NDKS[@]} -gt 0 ] || NDKS=("$SDK"/ndk/*)
for NDK in "${NDKS[@]}"; do
  TC=$NDK/toolchains/llvm/prebuilt/linux-x86_64
  LIB=$TC/sysroot/usr/lib/aarch64-linux-android
  [ -f "$LIB/libc++_static.a" ] && [ -f "$LIB/libc++abi.a" ] || continue
  REL=r$(basename "$NDK" | cut -d. -f1)
  SO=$WORK/libcxx-ndk-$REL-arm64.so
  "$TC/bin/clang" --target=aarch64-linux-android24 -shared -nostdlib++ -o "$SO" \
    -Wl,--whole-archive "$LIB/libc++_static.a" "$LIB/libc++abi.a" -Wl,--no-whole-archive \
    -Wl,-z,max-page-size=16384 -Wl,--allow-shlib-undefined -lc -lm -ldl
  printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"build_signatures\",\"arguments\":{\"reference\":\"$SO\",\"out\":\"$OUT/libcxx-ndk-$REL-arm64.sig.json\",\"limit\":60000}}}" \
    | "$MCP"
  echo
done
