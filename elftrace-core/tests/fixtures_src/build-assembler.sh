#!/bin/sh
# Rebuild tests/fixtures/assembler.txt: each instruction of assembler.txt with the
# bytes the NDK's assembler makes of it.
# shellcheck disable=SC2086  # the flags are meant to split into words
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_ROOT:-/opt/android-ndk-r30}
bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
: > "$work/out"
for arch in aarch64 arm thumb x86_64 i686; do
    sed -n "/^\[$arch\]/,/^\[/p" "$here/assembler.txt" | grep -v '^\[' > "$work/lines"
    case $arch in
    aarch64) target=aarch64-linux-android24 head='.arch armv8.5-a' ;;
    arm) target=armv7a-linux-androideabi24 head='.syntax unified
.arch_extension idiv
.arm' ;;
    thumb) target=armv7a-linux-androideabi24 head='.syntax unified
.arch_extension idiv
.thumb' ;;
    x86_64) target=x86_64-linux-android24 head='.intel_syntax noprefix' ;;
    i686) target=i686-linux-android24 head='.intel_syntax noprefix' ;;
    esac
    { echo "$head"; cat "$work/lines"; } > "$work/in.s"
    "$bin/clang" --target=$target -c "$work/in.s" -o "$work/in.o"
    "$bin/llvm-objdump" -d "$work/in.o" |
        sed -n 's/^ *[0-9a-f]*: \([0-9a-f ]*[0-9a-f]\).*/\1/p' > "$work/bytes"
    [ "$(wc -l < "$work/lines")" = "$(wc -l < "$work/bytes")" ]
    echo "[$arch]" >> "$work/out"
    paste -d '|' "$work/bytes" "$work/lines" >> "$work/out"
done
cp "$work/out" "$here/../fixtures/assembler.txt"
