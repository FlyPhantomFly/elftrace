#!/bin/sh
# Rebuild tests/fixtures/neon_sample_arm32.so from neon_sample.c with the NDK's
# armv7 clang and NEON enabled. The object is committed so the test suite never
# needs a cross toolchain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_HOME:-/opt/android-ndk-r30}
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
${CC_ARM32:-$bin/armv7a-linux-androideabi24-clang} \
    -O1 -shared -nostdlib -fPIC -fno-builtin -mfpu=neon \
    -o "$here/../fixtures/neon_sample_arm32.so" "$here/neon_sample.c"
