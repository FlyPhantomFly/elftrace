# Bundled signature libraries

The app's Library Functions sheet uses all of them; `identify_functions` does
too, or takes one by name. All are arm64.

| File | Built from | Bodies |
|---|---|---|
| `libcxx-ndk-arm64.sigz` | `libc++_static.a` and `libc++abi.a` (with libunwind) of NDK 26.3, 27.1, 27.2 and 29.0 | 3,574 |
| `openssl-arm64.sigz` | libcrypto and libssl of OpenSSL 1.1.1g, 1.1.1l, 1.1.1q, 3.0.15, 3.3.3, 3.5.10 and 3.6.2 | 30,151 |
| `boringssl-arm64.sigz` | libcrypto and libssl of four BoringSSL builds, August 2024 to November 2025 | 7,711 |
| `flutter-arm64.sigz` | `libflutter.so` (release) of Flutter 3.27.4, 3.29.3, 3.32.8, 3.35.7, 3.38.10, 3.41.9, 3.44.9, 3.47.9 and 3.50.4 | 84,472 |

A file holds names, sizes and hashes, no code. Rebuild with
`tools/build_signature_libs.sh`, which has the addresses and checksums of the
references. Unity publishes no engine with symbols; those who have the editor
can run `build_signatures` on `libunity.sym.so` of their version and put the
file into `ELFTrace/signatures` on the phone.
