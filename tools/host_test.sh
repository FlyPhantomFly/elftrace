#!/usr/bin/env bash
# Run the Rust test suite on a host without gcc-aarch64-linux-gnu (CI has it).
#
#   tools/host_test.sh [cargo test args...]     e.g. tools/host_test.sh --test mcp_tests
#
# Creates shims in elftrace-core/target/host-shims that point
# aarch64-linux-gnu-gcc/readelf and `clang --target=aarch64-linux-gnu` at the
# NDK clang (Android sysroot), builds the propagation fixture once into
# target/fixtures_accuracy, then runs `cargo test --all --no-fail-fast` with one
# test thread (several tests share process-global state). Exit status is cargo's.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CORE=$ROOT/elftrace-core
NDK=${ANDROID_NDK_HOME:-$HOME/opt/android-ndk-r29}
BIN=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
TARGET=${CARGO_TARGET_DIR:-$CORE/target}
SHIMS=$TARGET/host-shims
mkdir -p "$SHIMS"
if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 || [ "$(command -v aarch64-linux-gnu-gcc)" = "$SHIMS/aarch64-linux-gnu-gcc" ]; then
  cat > "$SHIMS/aarch64-linux-gnu-gcc" <<SHIM
#!/bin/bash
# GCC forwards "-Wl,-e NAME" in order; clang treats NAME as an input file.
args=()
while [ \$# -gt 0 ]; do
  if [ "\$1" = "-fno-ipa-icf" ]; then shift; continue; fi
  if [ "\$1" = "-Wl,-e" ]; then args+=("-Wl,-e,\$2"); shift 2; else args+=("\$1"); shift; fi
done
exec "$BIN/clang" --target=aarch64-linux-android24 -fuse-ld=lld -Wno-unused-command-line-argument "\${args[@]}"
SHIM
  ln -sf "$BIN/llvm-readelf" "$SHIMS/aarch64-linux-gnu-readelf"
  HOST_CLANG=$(PATH=$(echo "$PATH" | tr ':' '\n' | grep -vx "$SHIMS" | paste -sd:) command -v clang || echo /usr/bin/clang)
  cat > "$SHIMS/clang" <<SHIM
#!/bin/bash
# Only --target=aarch64-linux-gnu goes to the NDK clang; everything else to host clang.
for a in "\$@"; do
  if [ "\$a" = "--target=aarch64-linux-gnu" ]; then
    args=(); for b in "\$@"; do [ "\$b" = "--target=aarch64-linux-gnu" ] && b=--target=aarch64-linux-android24; args+=("\$b"); done
    exec "$BIN/clang" "\${args[@]}"
  fi
done
exec "$HOST_CLANG" "\$@"
SHIM
  chmod +x "$SHIMS/aarch64-linux-gnu-gcc" "$SHIMS/clang"
  export PATH=$SHIMS:$PATH
fi
export ELFTRACE_FIXTURES_DIR=${ELFTRACE_FIXTURES_DIR:-$TARGET/fixtures_accuracy}
[ -f "$ELFTRACE_FIXTURES_DIR/fx_a64_clones.so" ] || bash "$CORE/tests/fixtures_src/build_clones.sh" "$ELFTRACE_FIXTURES_DIR"
cd "$CORE"
cargo test --all --no-fail-fast "$@" -- --test-threads=1
