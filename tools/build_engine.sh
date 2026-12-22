#!/usr/bin/env bash
# Build the arm64 engine (libelftrace.so) and the Ghidra helper
# (libelftrace_decomp.so) into app/src/main/jniLibs/arm64-v8a, as CI does.
#
#   tools/build_engine.sh            # then: ./gradlew testDebugUnitTest assembleRelease
#
# Needs cargo-ndk and an NDK (ANDROID_NDK_HOME, default ~/opt/android-ndk-r29;
# CI uses r30). libnative_rt.so (Ghidra) is prebuilt and already in jniLibs.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NDK=${ANDROID_NDK_HOME:-$HOME/opt/android-ndk-r29}
OUT=$ROOT/app/src/main/jniLibs
export ANDROID_NDK_HOME=$NDK ANDROID_NDK_ROOT=$NDK ANDROID_NDK=$NDK
# The empty libpthread.a the NDK lacks; bindgen and cmake settings as in CI.
export LDFLAGS="-L$ROOT/elftrace-core/android"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--target=aarch64-linux-android24 --sysroot=$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot -isystem $NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/aarch64-linux-android"
export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android=$ROOT/elftrace-core/android/android.toolchain.cmake
# Recorded in the engine (server_status "build", elftrace-mcp --version).
ELFTRACE_CARGO_NDK_VERSION=$(cargo ndk --version 2>/dev/null | head -1 || true)
export ELFTRACE_CARGO_NDK_VERSION
cd "$ROOT/elftrace-core"
cargo ndk -t arm64-v8a -p 24 -o "$OUT" build --release --locked
TARGET=${CARGO_TARGET_DIR:-$ROOT/elftrace-core/target}
cp "$TARGET/aarch64-linux-android/release/elftrace_decomp" "$OUT/arm64-v8a/libelftrace_decomp.so"
ls -la "$OUT/arm64-v8a"
