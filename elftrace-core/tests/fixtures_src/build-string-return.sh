#!/bin/sh
# Rebuild tests/fixtures/string_return.so. Needs an aarch64-linux-gnu compiler
# (or pass one as $CC, e.g. CC="zig cc -target aarch64-linux-gnu"). The object
# is committed so the test suite never needs a cross toolchain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cc=${CC:-aarch64-linux-gnu-gcc}
$cc -O1 -shared -nostdlib -fPIC -fno-stack-protector -fno-builtin \
    -o "$here/../fixtures/string_return.so" "$here/string_return.c"
