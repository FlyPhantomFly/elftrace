#!/bin/sh
# Rebuild packed_<arch>_<form>.so with the NDK: one library for each processor
# and each form lld can write its dynamic relocations in.
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_ROOT:-/opt/android-ndk-r30}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
flags="-O1 -shared -nostdlib -fPIC -fvisibility=hidden -s -funwind-tables -fno-exceptions"
flags="$flags -fno-stack-protector -Wl,--unresolved-symbols=ignore-all"
for target in aarch64-linux-android30 armv7a-linux-androideabi30 \
    x86_64-linux-android30 i686-linux-android30; do
    for form in none relr android android+relr; do
        name=$(echo "$form" | sed 's/none/plain/; s/android+relr/both/; s/android/aps2/')
        "$bin/$target-clang++" $flags "-Wl,--pack-dyn-relocs=$form" \
            -o "$here/../fixtures/packed_${target%%-*}_$name.so" "$here/packed_relocs.cpp"
    done
done
