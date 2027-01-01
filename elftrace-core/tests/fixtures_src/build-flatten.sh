#!/bin/sh
# Rebuild flatten_*.so for tests/cff_tests.rs with the NDK clang.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_ROOT:-${ANDROID_NDK:-/opt/android-ndk-r30}}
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
# Dispatchers through tables of pointers or relative offsets.
"$bin/aarch64-linux-android24-clang" -shared -fPIC -nostdlib -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_table_aarch64.so" "$here/table_aarch64.s"
"$bin/x86_64-linux-android24-clang" -shared -nostdlib -fPIC -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_table_x86_64.so" "$here/table_x86_64.s"
"$bin/armv7a-linux-androideabi24-clang" -shared -nostdlib -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_table_arm.so" "$here/table_arm.s"
"$bin/armv7a-linux-androideabi24-clang" -shared -nostdlib -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_table_thumb.so" "$here/table_thumb.s"
"$bin/i686-linux-android24-clang" -shared -nostdlib -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_table_i686.so" "$here/table_i686.s"
# A compare tree entered in the middle, and a dispatcher of its own inside a
# case block.
"$bin/aarch64-linux-android24-clang" -shared -nostdlib -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_multi.so" "$here/multi.s"
"$bin/aarch64-linux-android24-clang" -shared -fPIC -O0 -nostdlib \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_nested.so" "$here/nested.c"
# A dispatcher that moves a value into x8 before a case calls a known function.
"$bin/aarch64-linux-android24-clang" -shared -nostdlib -Wl,--build-id=none \
    -o "$here/../fixtures/flatten_folded_call.so" "$here/folded_call.s"
