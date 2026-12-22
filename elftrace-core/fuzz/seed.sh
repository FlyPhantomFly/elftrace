#!/usr/bin/env bash
# Fill fuzz/corpus/<target> with the committed fixtures as starting points.
#   fuzz/seed.sh          then: cargo +nightly fuzz run <target>
set -euo pipefail
FUZZ=$(cd "$(dirname "$0")" && pwd)
FIXTURES=$FUZZ/../tests/fixtures
CORPUS=$FUZZ/corpus
mkdir -p "$CORPUS"/{elf,apk,manifest,resources,dex,hermes}
cp "$FIXTURES"/*.so "$CORPUS/elf/"
cp "$FIXTURES"/*.apk "$CORPUS/apk/"
unzip -p "$FIXTURES/sample.apk" AndroidManifest.xml > "$CORPUS/manifest/sample"
unzip -p "$FIXTURES/sample.apk" resources.arsc > "$CORPUS/resources/sample"
cp "$FIXTURES"/*.dex "$CORPUS/dex/"
cp "$FIXTURES"/sample.hbc "$FIXTURES"/hermes/*.hbc "$CORPUS/hermes/"
for target in elf apk manifest resources dex hermes; do
  for crasher in "$FIXTURES/crashers/$target"/*; do
    if [ -f "$crasher" ]; then cp "$crasher" "$CORPUS/$target/"; fi
  done
done
