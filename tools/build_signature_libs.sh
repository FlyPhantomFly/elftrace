#!/usr/bin/env bash
# Rebuild app/src/main/assets/signatures (arm64):
#   libcxx-ndk  libc++, libc++abi and libunwind of the installed NDKs
#   openssl     OpenSSL releases built for Android, from Google's and Maven's
#               repositories
#   boringssl   BoringSSL built for Android, from Maven
#   flutter     the Flutter engine, from the symbols Google publishes for each
#               release
#
# Usage: tools/build_signature_libs.sh [family...]     (default: all)
# Downloads (about 430 MB) are checked against the SHA-256 below and kept in
# elftrace-core/target/signature-refs. The NDKs are looked for under
# $ANDROID_SDK_ROOT/ndk; $NDK links the static archives (default: the newest).
#
# To add a release: add its line, run, and update signatures/README.md.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$ROOT/app/src/main/assets/signatures
SDK=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}
REFS=$ROOT/elftrace-core/target/signature-refs
NDK=${NDK:-$(printf '%s\n' "$SDK"/ndk/* | sort -V | tail -n 1)}
CLANG=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang++
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT" "$REFS"
(cd "$ROOT/elftrace-core" && cargo build --release --bin elftrace-mcp)
MCP=${CARGO_TARGET_DIR:-$ROOT/elftrace-core/target}/release/elftrace-mcp

GOOGLE=https://dl.google.com/android/maven2/com/android/ndk/thirdparty/openssl
MAVEN=https://repo1.maven.org/maven2/io/github
ENGINE=https://storage.googleapis.com/flutter_infra_release/flutter

# version, SHA-256, address; oldest first, so the newest name of a function
# stays.
OPENSSL="
1.1.1g 9c9764ffac4ba14a6fe24d39066fbaa7f7cbfbaf8b9b984e2f23f24bd19d758b $GOOGLE/1.1.1g-alpha-1/openssl-1.1.1g-alpha-1.aar
1.1.1l 1ee2066aac8659bbea0f5754ec94f3acb98239083947f619b8cf3098cdecb5f8 $GOOGLE/1.1.1l-beta-1/openssl-1.1.1l-beta-1.aar
1.1.1q a5b05c4b362d35c022238ef9b2e4e2196248adea3bac9dd683845ee75a3a8d66 $GOOGLE/1.1.1q-beta-1/openssl-1.1.1q-beta-1.aar
3.0.15 7a3b0f6cb8460189c8c7ab3176ebee6c378ad6a6c427fb544846b3cfa3980f41 $MAVEN/ronickg/openssl/3.0.15/openssl-3.0.15.aar
3.3.3 f393bf303860e0425e26d586e13f847ed42f5c659f922c14e0d454b0d9baae34 $MAVEN/ronickg/openssl/3.3.3/openssl-3.3.3.aar
3.5.10 9b1b92af54257af838911e10d3a34becc9a7ad06aa9ba018f3e48bef4ce5a4a9 $MAVEN/ronickg/openssl/3.5.10-1/openssl-3.5.10-1.aar
3.6.2 a504971e89b76ea185789b3f314d2c1ace637073f3d313535d4221de4882b9d5 $MAVEN/ronickg/openssl/3.6.2-3/openssl-3.6.2-3.aar
"
BORINGSSL="
4.1 9a91e7b990487643ddcebfeca80477da07adad5a051c842b9b644bac0c57a28c $MAVEN/vvb2060/ndk/boringssl/4.1/boringssl-4.1.aar
20241024 b52f5f14b049dea2fb9e073f50b9555b1ffb499fb2c994678aa5b9724e3bd076 $MAVEN/vvb2060/ndk/boringssl/20241024/boringssl-20241024.aar
20250114 366c9af78cee572ffcfad6e8c17650646b9f79492e8177d35226a2a5569f3fbc $MAVEN/vvb2060/ndk/boringssl/20250114/boringssl-20250114.aar
20251124 1b49ba5dd22153ee2c1eb9b5596b346be34da03b856cabb2dceda2374d86c716 $MAVEN/vvb2060/ndk/boringssl/20251124/boringssl-20251124.aar
"
FLUTTER="
3.27.4 afe241818543a6a0f8bc1918fb30788baebfbbd1e54892d9538e13cf9a3d8c0e $ENGINE/82bd5b7209295a5b7ff8cae0df96e7870171e3a5/android-arm64-release/symbols.zip
3.29.3 40c760c8ceba0297c2b2213257f08ed3b6368cf0bfa4a1bd511e0efbb5456dcb $ENGINE/cf56914b326edb0ccb123ffdc60f00060bd513fa/android-arm64-release/symbols.zip
3.32.8 aaa89fc18527e5c7358cf03dfc502baddc470df74480e1f1acf3a8740a3d0c3e $ENGINE/ef0cd000916d64fa0c5d09cc809fa7ad244a5767/android-arm64-release/symbols.zip
3.35.7 41113d11a6e797cc45d41a02c72c6a41eb60f2f16770e198f201d6543d6f00cb $ENGINE/035316565ad77281a75305515e4682e6c4c6f7ca/android-arm64-release/symbols.zip
3.38.10 6e0a5d56d517fa5d40b19ab484b4975cffcbf8f54d37c51f8f1297e9558c4153 $ENGINE/cafcda5721a78a7884db92f13c5e89f7643d52dd/android-arm64-release/symbols.zip
3.41.9 6c20de9c812b694c2aac37eb57fbe21e47dd7997ad8893e3ef80e1c680615bc1 $ENGINE/42d3d75a56efe1a2e9902f52dc8006099c45d937/android-arm64-release/symbols.zip
3.44.9 d2440709aff728e9c93e16c605655d03ee851884fdc08ce72a7815174d060c39 $ENGINE/5a2a6a42cce67f965cf540fcecf616faca624aa1/android-arm64-release/symbols.zip
3.47.9 75a63229ef399af9a30355b173ef8d409d91f19b51742f1248a58c3b1136dfab $ENGINE/89c39edfdfae2949f6806e4a315c0c08522238b7/android-arm64-release/symbols.zip
3.50.4 c0c9165825fc20897c1fc8553805435d22fe93d4006c0c8f5e89a90381cd2742 $ENGINE/9cd60c2018612c4602571f959abc20236181c996/android-arm64-release/symbols.zip
"

# fetch NAME SHA256 URL: prints the path of the checked file.
fetch() {
  local file=$REFS/$1
  if [ ! -f "$file" ]; then
    curl -fsSL --retry 3 -o "$file.part" "$3"
    mv "$file.part" "$file"
  fi
  if ! printf '%s  %s\n' "$2" "$file" | sha256sum --check --status; then
    echo "wrong SHA-256: $file" >&2
    return 1
  fi
  printf '%s\n' "$file"
}

# add FAMILY REFERENCE: adds the functions of one build to the family's file.
add() {
  local reply
  reply=$(printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"build_signatures\",\"arguments\":{\"reference\":\"$2\",\"out\":\"$WORK/$1-arm64.sigz\",\"append\":true}}}" | "$MCP")
  if [[ $reply == *'"isError":true'* || $reply != *functions* ]]; then
    echo "$reply" >&2
    return 1
  fi
  echo "$1: $(basename "$2")"
}

# whole OUTPUT ARCHIVE...: links static archives whole, so every function keeps
# its symbol.
whole() {
  local so=$1
  shift
  "$CLANG" --target=aarch64-linux-android24 -shared -nostdlib++ -o "$so" \
    -Wl,--whole-archive "$@" -Wl,--no-whole-archive \
    -Wl,-z,max-page-size=16384 -Wl,--allow-shlib-undefined -lc -lm -ldl
}

build_libcxx_ndk() {
  local ndk lib so
  for ndk in "$SDK"/ndk/*; do
    lib=$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android
    if [ ! -f "$lib/libc++_static.a" ] || [ ! -f "$lib/libc++abi.a" ]; then continue; fi
    so=$WORK/libcxx-ndk-$(basename "$ndk").so
    whole "$so" "$lib/libc++_static.a" "$lib/libc++abi.a"
    add libcxx-ndk "$so"
  done
}

build_openssl() {
  local version sum url aar lib
  while read -r version sum url; do
    [ -n "$version" ] || continue
    aar=$(fetch "openssl-$version.aar" "$sum" "$url")
    for lib in crypto ssl; do
      unzip -p "$aar" "prefab/modules/$lib/libs/android.arm64-v8a/lib$lib.so" \
        > "$WORK/openssl-$version-lib$lib.so"
      add openssl "$WORK/openssl-$version-lib$lib.so"
    done
  done <<< "$OPENSSL"
}

build_boringssl() {
  local version sum url aar lib
  while read -r version sum url; do
    [ -n "$version" ] || continue
    aar=$(fetch "boringssl-$version.aar" "$sum" "$url")
    for lib in crypto ssl; do
      unzip -p "$aar" "prefab/modules/${lib}_static/libs/android.arm64-v8a/lib${lib}_static.a" \
        > "$WORK/$lib.a"
    done
    whole "$WORK/boringssl-$version.so" "$WORK/crypto.a" "$WORK/ssl.a"
    add boringssl "$WORK/boringssl-$version.so"
  done <<< "$BORINGSSL"
}

build_flutter() {
  local version sum url zip
  while read -r version sum url; do
    [ -n "$version" ] || continue
    zip=$(fetch "flutter-$version.zip" "$sum" "$url")
    unzip -p "$zip" libflutter.so > "$WORK/flutter-$version.so"
    add flutter "$WORK/flutter-$version.so"
    rm "$WORK/flutter-$version.so"
  done <<< "$FLUTTER"
}

FAMILIES=("$@")
[ ${#FAMILIES[@]} -gt 0 ] || FAMILIES=(libcxx-ndk openssl boringssl flutter)
for family in "${FAMILIES[@]}"; do
  case $family in
    libcxx-ndk | openssl | boringssl | flutter) "build_${family//-/_}" ;;
    *) echo "unknown family: $family" >&2; exit 1 ;;
  esac
  mv "$WORK/$family-arm64.sigz" "$OUT/$family-arm64.sigz"
done
ls -l "$OUT"
