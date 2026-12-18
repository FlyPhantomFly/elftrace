#!/bin/sh
# Rebuild tests/fixtures/arm32_sample.so and its stripped twin. Needs an armv7
# clang from the NDK (or pass one as $CC, and its llvm-strip as $STRIP).
# The objects are committed so the test suite never needs a cross toolchain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_ROOT:-/opt/android-ndk-r30}
cc=${CC:-$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi24-clang}
strip=${STRIP:-$(dirname "$cc")/llvm-strip}

"$cc" -c -fPIC -O1 -marm -o "$here/arm32_arm.o" "$here/arm32_arm.c"
"$cc" -c -fPIC -O1 -mthumb -o "$here/arm32_thumb.o" "$here/arm32_thumb.c"
"$cc" -shared -o "$here/../fixtures/arm32_sample.so" \
    "$here/arm32_arm.o" "$here/arm32_thumb.o"
cp "$here/../fixtures/arm32_sample.so" "$here/../fixtures/arm32_stripped.so"
"$strip" --strip-all "$here/../fixtures/arm32_stripped.so"
rm -f "$here/arm32_arm.o" "$here/arm32_thumb.o"
