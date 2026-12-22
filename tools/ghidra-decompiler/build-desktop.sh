#!/usr/bin/env bash
# Build Ghidra's decompiler as a shared library for a desktop elftrace-mcp.
#
#   tools/ghidra-decompiler/build-desktop.sh OUTPUT      (libnative_rt.so or .dylib)
#
# Works on Linux and macOS with a C++ compiler, git and zlib. The source is the
# decompiler folder of the Ghidra release below, fetched from GitHub into
# elftrace-core/target/ghidra-src; GHIDRA_SRC names an existing checkout.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 OUTPUT" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
mkdir -p "$(dirname "$1")"
OUTPUT=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
# Ghidra_12.2_build. The SLEIGH files in the app work with this version.
COMMIT=8ca9077040cc43cd790babcfccf19475622a3e9a
SRC=${GHIDRA_SRC:-$ROOT/elftrace-core/target/ghidra-src}
CPP=$SRC/Ghidra/Features/Decompiler/src/decompile/cpp
CXX=${CXX:-c++}
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN)}

if [ -z "${GHIDRA_SRC:-}" ] && [ "$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)" != "$COMMIT" ]; then
  rm -rf "$SRC"
  git init -q "$SRC"
  git -C "$SRC" remote add origin https://github.com/NationalSecurityAgency/ghidra
  git -C "$SRC" sparse-checkout set --no-cone \
    /Ghidra/Features/Decompiler/src/decompile/cpp/ /LICENSE /NOTICE
  git -C "$SRC" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
  git -C "$SRC" checkout -q FETCH_HEAD
fi

OBJ=$(dirname "$OUTPUT")/ghidra-obj
rm -rf "$OBJ"
mkdir -p "$OBJ"
# Not the parts for Ghidra's own process, the SLEIGH compiler, programs with a
# main and what needs libbfd.
find "$CPP" -maxdepth 1 -name '*.cc' \
  ! -name '*ghidra*' ! -name 'slgh_compile.cc' ! -name 'slghparse.cc' ! -name 'slghscan.cc' \
  ! -name 'consolemain.cc' ! -name 'sleighexample.cc' ! -name 'test.cc' \
  ! -name '*bfd*' ! -name 'analyzesigs.cc' ! -name 'codedata.cc' > "$OBJ/sources"
echo "$HERE/adapter.cc" >> "$OBJ/sources"
export CXX CPP OBJ
# shellcheck disable=SC2016 # the inner shell expands these
xargs -P "$JOBS" -I{} sh -c \
  '"$CXX" -std=c++11 -O2 -fPIC -fsigned-char -w -D__TERMINAL__ -I"$CPP" -c "$1" -o "$OBJ/$(basename "$1" .cc).o"' \
  _ {} < "$OBJ/sources"
# Linking the objects themselves keeps the static registrations that an
# archive would drop.
"$CXX" -shared -o "$OUTPUT" "$OBJ"/*.o -lz
rm -rf "$OBJ"
ls -l "$OUTPUT"
