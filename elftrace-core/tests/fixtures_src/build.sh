#!/bin/sh
# Rebuild tests/fixtures/emu_sample.so. Needs aarch64-linux-gnu-gcc (or pass a
# cross gcc as $CC). The object is committed so the test suite never needs a
# cross toolchain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cc=${CC:-aarch64-linux-gnu-gcc}
"$cc" -O1 -shared -nostdlib -fPIC -fno-stack-protector \
    -o "$here/../fixtures/emu_sample.so" "$here/emu_sample.c"
