#!/usr/bin/env bash
# Build the desktop MCP server and pack it:
#
#   tools/build_desktop.sh [OUTPUT_FOLDER]        (default: elftrace-core/target/desktop)
#
# writes elftrace-mcp-<version>-<system>-<machine>.tar.gz with elftrace-mcp, the
# Ghidra helper and library, share/ (SLEIGH specs, plugins, signatures), the
# guide and the licenses. Linux and macOS, for the machine it runs on. Needs
# Rust, a C and C++ compiler, cmake, libclang, git and zlib.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$ROOT/elftrace-core/target/desktop}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
case $(uname -s) in
  Linux) SYSTEM=linux LIB=libnative_rt.so ;;
  Darwin) SYSTEM=macos LIB=libnative_rt.dylib ;;
  *) echo "only Linux and macOS are supported" >&2; exit 1 ;;
esac
MACHINE=$(uname -m)
[ "$MACHINE" != aarch64 ] || MACHINE=arm64

cd "$ROOT/elftrace-core"
cargo build --release --locked --bin elftrace-mcp --bin elftrace_decomp
BIN=${CARGO_TARGET_DIR:-$ROOT/elftrace-core/target}/release
VERSION=$("$BIN/elftrace-mcp" --version | awk 'NR == 1 { print $2 }')
NAME=elftrace-mcp-$VERSION-$SYSTEM-$MACHINE
rm -rf "${OUT:?}/$NAME"
mkdir -p "$OUT/$NAME/share"
cp "$BIN/elftrace-mcp" "$BIN/elftrace_decomp" "$OUT/$NAME/"
"$ROOT/tools/ghidra-decompiler/build-desktop.sh" "$OUT/$NAME/$LIB"
strip -x "$OUT/$NAME/$LIB"
for part in sleigh plugins signatures; do
  cp -R "$ROOT/app/src/main/assets/$part" "$OUT/$NAME/share/"
done
cp "$ROOT/LICENSE" "$OUT/$NAME/"
cp "$ROOT/docs/DESKTOP.md" "$OUT/$NAME/README.md"
python3 "$ROOT/tools/third_party_licenses.py" \
  --ghidra "${GHIDRA_SRC:-$ROOT/elftrace-core/target/ghidra-src}" \
  > "$OUT/$NAME/THIRD-PARTY-LICENSES.txt"
tar -C "$OUT" -czf "$OUT/$NAME.tar.gz" "$NAME"
rm -rf "${OUT:?}/$NAME"
ls -l "$OUT/$NAME.tar.gz"
