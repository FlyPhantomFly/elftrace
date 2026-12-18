# CMake toolchain shim for cross-building the vendored Unicorn (unicorn-engine-sys)
# with cargo-ndk.
#
# Unicorn's CMakeLists.txt probes the compiler's predefines to pick its host
# arch when ANDROID_ABI is not set. libclang/cmake are invoked without the
# target flag in that probe, so it reports __x86_64__ and Unicorn then passes
# `-m64 -mcx16` to the aarch64 compiler, which fails with
# "unsupported option '-mcx16' for target 'aarch64-linux-android24'".
#
# Defining ANDROID_ABI first takes Unicorn down its Android branch, then the
# NDK toolchain file does the real cross-compilation setup. Point cmake-rs at
# this file with CMAKE_TOOLCHAIN_FILE_aarch64_linux_android and set
# ANDROID_NDK_HOME.
set(ANDROID_ABI arm64-v8a CACHE STRING "" FORCE)
set(ANDROID_PLATFORM android-24 CACHE STRING "" FORCE)
if(NOT DEFINED ANDROID_NDK_HOME)
  set(ANDROID_NDK_HOME "$ENV{ANDROID_NDK_HOME}")
endif()
include("${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake")
