#!/bin/sh
# Rebuild switches_*.so for tests/switch_tests.rs and tests/roundtrip_tests.rs
# with the NDK clang.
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
            -Wl,--build-id=none "$@" -o "$here/../fixtures/switches_${name}_$level.so" \
            "$here/switches.c"
    done
}
build aarch64 aarch64-linux-android24
build arm armv7a-linux-androideabi24 -marm
build thumb armv7a-linux-androideabi24 -mthumb
build x86_64 x86_64-linux-android24
build i686 i686-linux-android24
"$bin/armv7a-linux-androideabi24-clang" -nostdlib -static -Wl,--build-id=none \
    -Wl,-e,gcc_addresses -o "$here/../fixtures/switches_gcc_arm.elf" "$here/switches_gcc.s"
