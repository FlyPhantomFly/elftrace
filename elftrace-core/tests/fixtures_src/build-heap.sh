#!/bin/sh
# Rebuild tests/fixtures/heap_sample.so (arm64) and heap_sample_x64.so (x86-64).
# Needs aarch64-linux-gnu-gcc and gcc; pass CC_ARM64 / CC_X64 to override. The
# objects are committed so the test suite never needs a cross toolchain.
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
flags="-O1 -shared -nostdlib -fPIC -fno-stack-protector -fno-builtin"
${CC_ARM64:-aarch64-linux-gnu-gcc} $flags \
    -o "$here/../fixtures/heap_sample.so" "$here/heap_sample.c"
${CC_X64:-gcc} $flags \
    -o "$here/../fixtures/heap_sample_x64.so" "$here/heap_sample.c"
