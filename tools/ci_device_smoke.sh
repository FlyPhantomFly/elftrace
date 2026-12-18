#!/usr/bin/env bash
# Install the APK on the connected device/emulator, start the MCP service and
# run tools/device_smoke.py against it. Used by the CI device-test job; also
# works on a rooted phone (set ANDROID_SERIAL). Usage: tools/ci_device_smoke.sh app.apk
set -euo pipefail
APK=${1:?usage: ci_device_smoke.sh app.apk}
HERE=$(cd "$(dirname "$0")" && pwd)
adb install -r "$APK"
# The service is not exported, so it is started from a root shell: adbd as
# root on an emulator, su on a rooted phone.
if adb root 2>/dev/null | grep -qv "cannot"; then sleep 3; fi
START="am start-foreground-service -n io.elftrace.app/.core.McpServerService -a io.elftrace.app.mcp.START --ei port 8765"
if [ "$(adb shell id -u | tr -d '\r')" = "0" ]; then
  adb shell "$START"
else
  adb shell su -c "'$START'"
fi
adb forward tcp:8765 tcp:8765
for _ in $(seq 1 60); do
  if curl -s -o /dev/null -X POST -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":0,"method":"ping"}' http://127.0.0.1:8765/mcp; then
    break
  fi
  sleep 2
done
BASE=$(adb shell pm path io.elftrace.app | head -1 | sed 's/^package://' | tr -d '\r')
APPLIBS="$(dirname "$BASE")/lib/arm64"
# The server only reads inside its home folder (default
# /storage/emulated/0/ELFTrace), so the test files, the app's own libraries,
# are copied into a scratch folder there and removed afterwards. The app
# needs all-files access to read shared storage; on an emulator it is granted
# here (a phone already has it from the app's own prompt).
HOME_DIR=/storage/emulated/0/ELFTrace
WORK=$HOME_DIR/ci-smoke
adb shell appops set io.elftrace.app MANAGE_EXTERNAL_STORAGE allow >/dev/null 2>&1 || true
adb shell "mkdir -p $WORK && cp $APPLIBS/libelftrace.so $APPLIBS/libnative_rt.so $WORK/"
status=0
python3 "$HERE/device_smoke.py" --lib-dir "$WORK" --json device_smoke.json "${@:2}" || status=$?
adb logcat -d -t 300 > logcat.txt || true
adb shell "rm -rf $WORK" || true
adb forward --remove tcp:8765 || true
exit $status
