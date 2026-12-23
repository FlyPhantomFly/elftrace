#!/bin/sh
# Rebuild tests/fixtures/tls_sample.so (arm64) and tls_sample_x64.so (x86-64).
# Needs aarch64-linux-gnu-gcc and gcc; pass CC_ARM64 / CC_X64 to override. The
# objects are committed so the test suite never needs a cross toolchain.
# The protector stays ON here on purpose: its prologue is what reads the
# thread pointer the emulator has to map.
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
flags="-O1 -shared -nostdlib -fPIC -fno-builtin"
${CC_ARM64:-aarch64-linux-gnu-gcc} $flags \
    -o "$here/../fixtures/tls_sample.so" "$here/tls_sample.c"
${CC_X64:-gcc} $flags \
    -o "$here/../fixtures/tls_sample_x64.so" "$here/tls_sample.c"
# The 32-bit images need a cross clang; the NDK ships both.
ndk=${ANDROID_NDK_HOME:-/opt/android-ndk-r30}
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
if [ -x "$bin/armv7a-linux-androideabi24-clang" ]; then
    ${CC_ARM32:-$bin/armv7a-linux-androideabi24-clang} $flags \
        -o "$here/../fixtures/tls_sample_arm32.so" "$here/tls_sample.c"
fi
if [ -x "$bin/i686-linux-android24-clang" ]; then
    ${CC_I686:-$bin/i686-linux-android24-clang} $flags \
        -o "$here/../fixtures/tls_sample_i386.so" "$here/tls_sample.c"
fi
