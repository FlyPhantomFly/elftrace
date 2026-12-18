#!/bin/sh
# Rebuild tests/fixtures/string_ref_aarch64.so (arm64) from string_ref.c.
# Needs an aarch64 cross gcc; override with CC_ARM64=/path/to/aarch64-linux-gnu-gcc.
set -e
cd "$(dirname "$0")/.."
CC_ARM64=${CC_ARM64:-aarch64-linux-gnu-gcc}
"$CC_ARM64" -shared -fPIC -O1 -nostdlib \
    -Wl,-e,use_add \
    -o fixtures/string_ref_aarch64.so fixtures_src/string_ref.c
