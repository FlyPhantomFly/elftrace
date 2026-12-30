#!/bin/sh
# Rebuild flatten_*.so for tests/cff_tests.rs with the NDK clang.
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
            -Wl,--build-id=none "$@" -o "$here/../fixtures/flatten_${name}_$level.so" \
            "$here/flatten.c"
    done
}
build aarch64 aarch64-linux-android24
# By hand: a step folded into the dispatcher.
"$bin/aarch64-linux-android24-clang" -shared -nostdlib -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_folded.so" "$here/folded.s"
# As packers and dumpers leave a library: no section headers, so no names and
# no `.eh_frame` to look up, only the unwind data the program headers give.
"$bin/aarch64-linux-android24-clang" -shared -fPIC -O2 -nostdlib \
    -fasynchronous-unwind-tables -Wl,--eh-frame-hdr -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_sectionless.so" "$here/flatten.c"
"$bin/llvm-objcopy" --strip-sections "$here/../fixtures/flatten_sectionless.so"
build arm armv7a-linux-androideabi24 -marm
build thumb armv7a-linux-androideabi24 -mthumb
build x86_64 x86_64-linux-android24
build i686 i686-linux-android24
