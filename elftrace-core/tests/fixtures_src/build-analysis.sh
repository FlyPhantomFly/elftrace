#!/bin/sh
# Rebuild analysis_*.so for tests/analysis_tests.rs with the NDK clang. They are
# committed, so the tests need no cross compiler.
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_HOME:-$HOME/opt/android-ndk-r29}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
# puts stays undefined, so it is called through the PLT. Hidden visibility
# makes the other calls direct.
flags="-shared -fPIC -O1 -nostdlib -fvisibility=hidden -fno-builtin
    -Wl,--unresolved-symbols=ignore-all -Wl,--build-id=none"
"$bin/aarch64-linux-android24-clang" $flags \
    -o "$here/../fixtures/analysis_aarch64.so" "$here/analysis.c"
"$bin/armv7a-linux-androideabi24-clang" $flags -mthumb \
    -o "$here/../fixtures/analysis_thumb.so" "$here/analysis.c"
"$bin/x86_64-linux-android24-clang" $flags \
    -o "$here/../fixtures/analysis_x86_64.so" "$here/analysis.c"
# The same library with only its dynamic symbols, as most shipped ones are.
"$bin/llvm-strip" --strip-all -o "$here/../fixtures/analysis_aarch64_stripped.so" \
    "$here/../fixtures/analysis_aarch64.so"
