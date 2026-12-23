#!/bin/sh
# Rebuild tests/fixtures/jni_sample.so (arm64), jni_sample_x64.so (x86-64) and
# jni_sample_arm32.so (armv7). Needs aarch64-linux-gnu-gcc, gcc and an armv7
# clang from the NDK; pass CC_ARM64 / CC_X64 / CC_ARM32 to override. The objects
# are committed so the test suite never needs a cross toolchain.
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
flags="-O1 -shared -nostdlib -fPIC -fno-stack-protector -fno-builtin"
${CC_ARM64:-aarch64-linux-gnu-gcc} $flags \
    -o "$here/../fixtures/jni_sample.so" "$here/jni_sample.c"
${CC_X64:-gcc} $flags \
    -o "$here/../fixtures/jni_sample_x64.so" "$here/jni_sample.c"
ndk=${ANDROID_NDK_ROOT:-/opt/android-ndk-r30}
"${CC_ARM32:-$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi24-clang}" \
    -O1 -shared -fPIC -fno-stack-protector -fno-builtin \
    -o "$here/../fixtures/jni_sample_arm32.so" "$here/jni_sample.c"
