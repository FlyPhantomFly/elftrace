#!/bin/sh
# Rebuild bogus_*.so for tests/bogus_tests.rs with the NDK clang.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_ROOT:-/opt/android-ndk-r30}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
build() {
    name=$1
    target=$2
    shift 2
    for level in O0 O2; do
        "$bin/$target-clang" -shared -fPIC -$level -nostdlib -fno-asynchronous-unwind-tables \
            -Wl,--build-id=none "$@" -o "$here/../fixtures/bogus_${name}_$level.so" \
            "$here/bogus.c"
    done
}
build aarch64 aarch64-linux-android24
# Atomics as single instructions, which the emulator's processor does not have,
# and as load and store pairs, whose stores it refuses.
build lse aarch64-linux-android24 -march=armv8.1-a+lse -mno-outline-atomics
build llsc aarch64-linux-android24 -march=armv8-a -mno-outline-atomics
build arm armv7a-linux-androideabi24 -marm
build thumb armv7a-linux-androideabi24 -mthumb
build x86_64 x86_64-linux-android24
build i686 i686-linux-android24
# Without a section table the code is found through the segments, and the
# functions through the unwind table.
"$bin/aarch64-linux-android24-clang" -shared -fPIC -O2 -nostdlib \
    -Wl,--build-id=none -o "$here/../fixtures/bogus_sectionless.so" "$here/bogus.c"
"$bin/llvm-objcopy" --strip-sections "$here/../fixtures/bogus_sectionless.so"
