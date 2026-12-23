#!/bin/sh
# Rebuild natives_table.so / natives_table_arm32.so (RegisterNatives tables) and
# cpp_classes.so / cpp_classes_arm32.so (C++ vtables) with the NDK clang, arm64
# and armv7 Thumb. The objects are committed so the test suite never needs a
# cross toolchain. Also builds conditions_*.so, roundtrip_*.so and emu_loader*.so (see below).
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_ROOT:-/opt/android-ndk-r30}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
flags="-O1 -shared -nostdlib -fPIC -fvisibility=hidden -s"
"$bin/aarch64-linux-android24-clang" $flags \
    -o "$here/../fixtures/natives_table.so" "$here/natives_table.c"
"$bin/armv7a-linux-androideabi24-clang" $flags -mthumb \
    -o "$here/../fixtures/natives_table_arm32.so" "$here/natives_table.c"
# cpp_classes.so and cpp_classes_arm32.so: vtables, RTTI and unwind entries.
# The C++ runtime symbols stay undefined, as in a library that uses
# libc++_shared.so.
flags="$flags -funwind-tables -fno-exceptions -Wl,--unresolved-symbols=ignore-all"
"$bin/aarch64-linux-android24-clang++" $flags \
    -o "$here/../fixtures/cpp_classes.so" "$here/cpp_classes.cpp"
"$bin/armv7a-linux-androideabi24-clang++" $flags -mthumb \
    -o "$here/../fixtures/cpp_classes_arm32.so" "$here/cpp_classes.cpp"
# conditions_*.so: compares and branches for the in-house decompiler.
for target in x86_64-linux-android24 i686-linux-android24 armv7a-linux-androideabi24; do
    "$bin/$target-clang" -shared -fPIC -O1 -nostdlib -Wl,-s \
        -o "$here/../fixtures/conditions_${target%%-*}.so" "$here/conditions.c"
done
# roundtrip_*.so: what the in-house decompiler writes for these is compiled and
# run by tests/roundtrip_tests.rs. `-fwrapv` keeps signed overflow defined.
for level in O1 O2; do
    flags="-shared -fPIC -$level -fwrapv -fno-vectorize -fno-slp-vectorize -nostdlib"
    for target in aarch64-linux-android24 x86_64-linux-android24; do
        "$bin/$target-clang" $flags \
            -o "$here/../fixtures/roundtrip_${target%%-*}_$level.so" "$here/roundtrip.c"
    done
    "$bin/i686-linux-android24-clang" $flags \
        -o "$here/../fixtures/roundtrip_i686_$level.so" "$here/roundtrip32.c"
    "$bin/armv7a-linux-androideabi24-clang" $flags -marm \
        -o "$here/../fixtures/roundtrip_arm_$level.so" "$here/roundtrip32.c"
    "$bin/armv7a-linux-androideabi24-clang" $flags -mthumb \
        -o "$here/../fixtures/roundtrip_thumb_$level.so" "$here/roundtrip32.c"
done
# emu_loader.so and emu_loader_arm32.so: relocations and time budget of the emulator.
"$bin/aarch64-linux-android24-clang" -shared -fPIC -O1 -nostdlib \
    -o "$here/../fixtures/emu_loader.so" "$here/emu_loader.c"
"$bin/armv7a-linux-androideabi24-clang" -shared -fPIC -O1 -nostdlib -mthumb \
    -o "$here/../fixtures/emu_loader_arm32.so" "$here/emu_loader.c"
# deep_nesting.so: a function that is slow to structure when an algorithm is.
"$bin/aarch64-linux-android24-clang" -shared -fPIC -O1 -nostdlib -fbracket-depth=600 \
    -Wl,--unresolved-symbols=ignore-all \
    -o "$here/../fixtures/deep_nesting.so" "$here/deep_nesting.c"
