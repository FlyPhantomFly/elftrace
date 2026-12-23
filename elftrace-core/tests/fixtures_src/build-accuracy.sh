#!/bin/sh
# Rebuild accuracy_*.so, structuring_aarch64.so, onload_aarch64.so and
# clones_aarch64.so with the NDK clang. They are committed, so the tests need no
# cross compiler and cannot skip themselves for want of a file.
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_HOME:-$HOME/opt/android-ndk-r29}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
flags="-shared -fPIC -nostdlib -Wl,--unresolved-symbols=ignore-all -Wl,--build-id=none"
for target in aarch64-linux-android24 armv7a-linux-androideabi24 \
        x86_64-linux-android24 i686-linux-android24; do
    for level in O0 O2; do
        "$bin/$target-clang" $flags -$level \
            -o "$here/../fixtures/accuracy_${target%%-*}_$level.so" "$here/accuracy.c"
    done
done
arm64="$bin/aarch64-linux-android24-clang $flags -O2"
$arm64 -o "$here/../fixtures/structuring_aarch64.so" "$here/structuring.c"
# With a dependency, as every real library has.
$arm64 -fstack-protector-all -Wl,--no-as-needed \
    -o "$here/../fixtures/onload_aarch64.so" "$here/onload.c" -lc
$arm64 -o "$here/../fixtures/clones_aarch64.so" "$here/fx_a64_clones.c"
