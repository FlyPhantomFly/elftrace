#!/bin/sh
# Rebuild emu_system_*.so for tests/emulator_system_tests.rs with the NDK clang.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_ROOT:-/opt/android-ndk-r30}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
build() {
    out=$1
    target=$2
    shift 2
    "$bin/$target-clang" -shared -fPIC -O1 -nostdlib -fvisibility=hidden "$@" \
        -Wl,--unresolved-symbols=ignore-all -o "$here/../fixtures/emu_system_$out.so" \
        "$here/emu_system.c"
}
build arm64 aarch64-linux-android24
build arm armv7a-linux-androideabi24 -marm
build thumb armv7a-linux-androideabi24 -mthumb
build x86_64 x86_64-linux-android24
build i686 i686-linux-android24
