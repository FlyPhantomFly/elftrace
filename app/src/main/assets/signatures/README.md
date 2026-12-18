# Bundled signature libraries

`identify_functions` takes one of these by name (`libcxx-ndk` merges them all).

| File | Built from | Functions |
|---|---|---|
| `libcxx-ndk-r26-arm64.sig.json` | NDK 26.3.11579264 `libc++_static.a` + `libc++abi.a` (includes libunwind), arm64, API 24 | 2,497 |
| `libcxx-ndk-r27-arm64.sig.json` | NDK 27.2.12479018, same archives | 2,558 |
| `libcxx-ndk-r29-arm64.sig.json` | NDK 29.0.14206865, same archives | 2,499 |

Rebuild with `tools/build_signature_libs.sh` (links each archive pair
whole into a shared object, then runs `build_signatures` on it).
