#!/usr/bin/env bash
# Sign a release APK in place with key rotation (APK Signature Scheme v3).
#
# 3.0.0 to 3.2.0 were signed with the maintainer's debug key. From 3.2.1 the
# ELFTrace release key signs the v3 block on Android 9 (API 28) and newer;
# the lineage tools/signing/elftrace-lineage.bin, signed once with the old
# key, proves the release key replaces it, so updates keep the app's data.
# v1 and v2 (read by Android 7 and 8) must still be signed with the oldest
# key in the lineage, so the old key is needed too.
#
# Usage: tools/sign_release.sh <apk>
#   ELFT_KEYSTORE       release keystore (default ~/.config/elftrace-signing/elftrace-release.jks)
#   ELFT_KEYSTORE_PASS  its password (default: read from keystore.pass beside it)
#   ELFT_OLD_KEYSTORE   the old key, alias androiddebugkey, password android
#                       (default ~/.android/debug.keystore)
set -euo pipefail

APK=${1:?usage: tools/sign_release.sh <apk>}
HERE=$(cd "$(dirname "$0")" && pwd)
LINEAGE="$HERE/signing/elftrace-lineage.bin"
KS=${ELFT_KEYSTORE:-$HOME/.config/elftrace-signing/elftrace-release.jks}
[ -f "$KS" ] || { echo "release keystore not found: $KS" >&2; exit 1; }
if [ -z "${ELFT_KEYSTORE_PASS:-}" ]; then
  PASS_FILE="$(dirname "$KS")/keystore.pass"
  [ -f "$PASS_FILE" ] || { echo "set ELFT_KEYSTORE_PASS or create $PASS_FILE" >&2; exit 1; }
  ELFT_KEYSTORE_PASS=$(cat "$PASS_FILE")
fi
export ELFT_KEYSTORE_PASS
OLD_KS=${ELFT_OLD_KEYSTORE:-$HOME/.android/debug.keystore}
[ -f "$OLD_KS" ] || { echo "old (3.0.0-3.2.0) keystore not found: $OLD_KS" >&2; exit 1; }

SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}
APKSIGNER=$(ls -d "$SDK"/build-tools/*/apksigner | sort -V | tail -1)

"$APKSIGNER" sign \
  --ks "$OLD_KS" --ks-key-alias androiddebugkey --ks-pass pass:android \
  --next-signer --ks "$KS" --ks-key-alias elftrace --ks-pass env:ELFT_KEYSTORE_PASS \
  --lineage "$LINEAGE" --rotation-min-sdk-version 28 \
  "$APK"
rm -f "$APK.idsig"

"$APKSIGNER" verify --print-certs "$APK" | grep -E "certificate SHA-256" | sort -u
