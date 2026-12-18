#!/usr/bin/env bash
# Build the host driver against an existing Sleigh/Ghidra build tree.
#   SLEIGH_BUILD=/path/to/sleigh/build ./build-host.sh
set -euo pipefail
cd "$(dirname "$0")"
SLEIGH_BUILD=${SLEIGH_BUILD:-/tmp/ghidra-spike/sleigh/build}
D="$SLEIGH_BUILD/_deps/ghidrasource-src/Ghidra/Features/Decompiler/src/decompile/cpp"
# --whole-archive is required: without it the XmlArchitectureCapability static
# singleton is dropped and load fails with "Unable to recognize imagefile".
g++ -std=c++11 -O2 -I"$D" -I"$SLEIGH_BUILD/include" adapter.cc driver.cc \
  -Wl,--whole-archive "$SLEIGH_BUILD/libdecomp.a" -Wl,--no-whole-archive \
  -o decomp_driver -lpthread -lz
echo "built $PWD/decomp_driver"

# Same C entry points as a host shared object, so the Rust side can exercise
# the real `dlopen("libnative_rt.so")` path on a desktop (the shipped one is
# arm64 for Android and cannot be loaded here).
g++ -std=c++11 -O2 -fPIC -shared -I"$D" -I"$SLEIGH_BUILD/include" adapter.cc \
  -Wl,--whole-archive "$SLEIGH_BUILD/libdecomp.a" -Wl,--no-whole-archive \
  -o libnative_rt_host.so -lpthread -lz
echo "built $PWD/libnative_rt_host.so"
