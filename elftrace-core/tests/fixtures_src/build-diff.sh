#!/bin/sh
# Rebuild tests/fixtures/diff_v1.so and diff_v2.so (AArch64). The NDK clang via
# tools/host_test.sh works too (CC=aarch64-linux-gnu-gcc .../build-diff.sh).
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
cd "$(dirname "$0")/.."
CC=${CC:-aarch64-linux-gnu-gcc}
FLAGS="-shared -fPIC -O2 -fno-ipa-icf -nostdlib"
"$CC" $FLAGS -o fixtures/diff_v1.so fixtures_src/diff_v1.c
"$CC" $FLAGS -o fixtures/diff_v2.so fixtures_src/diff_v2.c
