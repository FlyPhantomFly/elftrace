#!/usr/bin/env bash
# Cross-build libnative_rt.so for Android arm64.
#   NDK=/path/to/android-ndk SLEIGH_BUILD=/path/to/sleigh/build-arm64 ./build-android.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${NDK:?set NDK to an NDK root (API 24+, r30 tested)}"
SLEIGH_BUILD=${SLEIGH_BUILD:-/tmp/ghidra-spike/sleigh/build-arm64}
D="$SLEIGH_BUILD/_deps/ghidrasource-src/Ghidra/Features/Decompiler/src/decompile/cpp"
CXX="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++"

# The archive must have been configured with CMAKE_POSITION_INDEPENDENT_CODE=ON.
# It must also be compiled with -fsigned-char: Ghidra's XML hex decoder
# (loadimage_xml.cc) does `char c1,c2; ... while ((c1>0)&&(c2>0))`, and plain
# char is unsigned on the Android arm64 target, so end-of-stream (-1 -> 255)
# passes the test and the loop appends 0xff forever. Every <bytechunk> image
# then "loads" for minutes; the x86 host never sees it because char is signed
# there. -fsigned-char restores the semantics Ghidra is written for.
SIGNED_CHAR=0
for f in CMakeCache.txt build.ninja compile_commands.json; do
  if [ -f "$SLEIGH_BUILD/$f" ] && grep -q -- '-fsigned-char' "$SLEIGH_BUILD/$f"; then
    SIGNED_CHAR=1
  fi
done
if [ "$SIGNED_CHAR" != "1" ]; then
  echo "libdecomp.a at $SLEIGH_BUILD was not built with -fsigned-char." >&2
  echo "Reconfigure it with: cmake -DCMAKE_C_FLAGS=-fsigned-char -DCMAKE_CXX_FLAGS=-fsigned-char ..." >&2
  echo "Otherwise every binary image load loops in LoadImageXml on arm64." >&2
  exit 1
fi
# EXPORT_HIDING=1 keeps Ghidra's internal symbols out of .dynsym and exports
# only exports.map's six C entry points. It is off by default because the app
# hung on device with the hidden-export library, and this default reproduces
# the build that ran.
HIDE=()
LINK_HIDE=()
if [ "${EXPORT_HIDING:-0}" = "1" ]; then
  HIDE=(-fvisibility=hidden -fvisibility-inlines-hidden)
  LINK_HIDE=("-Wl,--exclude-libs,ALL" "-Wl,--version-script=$PWD/exports.map")
fi
"$CXX" -std=c++11 -O2 -fPIC "${HIDE[@]}" \
  -I"$D" -I"$SLEIGH_BUILD/include" -c adapter.cc -o adapter_arm64.o
# Static libc++: the app ships only libelftrace.so and this library, so a
# libc++_shared.so dependency would be satisfied by nothing at dlopen time.
"$CXX" -shared -O2 -fPIC adapter_arm64.o \
  -Wl,--whole-archive "$SLEIGH_BUILD/libdecomp.a" -Wl,--no-whole-archive \
  "${LINK_HIDE[@]}" \
  -Wl,-z,max-page-size=16384 -static-libstdc++ -lz -o libnative_rt.so
# The archive carries its debug info; un-stripped this is 11.5 MB.
BIN="$(dirname "$CXX")"
"$BIN/llvm-strip" --strip-unneeded libnative_rt.so

# The map is the contract with elftrace-core/src/ghidra.rs; a symbol that goes
# missing here is a dlsym miss at runtime, so fail the build instead.
if [ "${EXPORT_HIDING:-0}" = "1" ]; then
  exported=$("$BIN/llvm-nm" -D --defined-only --extern-only libnative_rt.so | awk '{print $NF}' | sort)
  expected=$(grep -o 'ghidra_[a-z_]*' exports.map | sort)
  if [ "$exported" != "$expected" ]; then
    echo "unexpected dynamic exports:" >&2
    diff <(echo "$expected") <(echo "$exported") >&2 || true
    exit 1
  fi
  echo "built $PWD/libnative_rt.so ($(echo "$expected" | wc -l) exports)"
else
  count=$("$BIN/llvm-nm" -D --defined-only --extern-only libnative_rt.so | wc -l)
  echo "built $PWD/libnative_rt.so ($count dynamic symbols)"
fi
# The committed copy is app/src/main/jniLibs/arm64-v8a/libnative_rt.so, and CI
# compares it with libnative_rt.sha256. Update both together.
sha256sum libnative_rt.so
