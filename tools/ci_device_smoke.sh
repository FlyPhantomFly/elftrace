#!/usr/bin/env bash
# Install the APK on the connected device/emulator, start the MCP service and
# run tools/device_smoke.py against it, then tools/device_ui.py on the app's
# screens. Used by the CI device-test job; also works on a rooted phone (set
# ANDROID_SERIAL).
#
#   tools/ci_device_smoke.sh app.apk [--cancel]
#
# UI_DISPLAY=N runs the screens on another display (see device_ui.py), and
# UI_DISPLAY=none skips them, for a phone that is in use. Results go to
# device_smoke.json, device_ui.json and logcat.txt in the current folder.
set -euo pipefail
APK=${1:?usage: ci_device_smoke.sh app.apk}
HERE=$(cd "$(dirname "$0")" && pwd)
# The server only reads inside its home folder (default
# /storage/emulated/0/ELFTrace), so the test files, the app's own libraries,
# and three fixtures are copied into a scratch folder there, a plugin into
# plugins/, and removed afterwards. The app
# needs all-files access to read shared storage; on an emulator it is granted
# here (a phone already has it from the app's own prompt).
HOME_DIR=/storage/emulated/0/ELFTrace
WORK=$HOME_DIR/ci-smoke
PLUGIN=$HOME_DIR/plugins/ci-home-plugin.json
FIXTURES=$HERE/../elftrace-core/tests/fixtures
FORWARDED=0
# shellcheck disable=SC2317,SC2329  # run by the trap; the code depends on the version
cleanup() {
  adb shell "rm -rf $WORK $PLUGIN" >/dev/null 2>&1 || true
  if [ "$FORWARDED" = "1" ]; then
    adb forward --remove tcp:8765 >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
adb install -r "$APK"
# The service is not exported, so it is started from a root shell: adbd as
# root on an emulator, su on a rooted phone.
if adb root 2>/dev/null | grep -qv "cannot"; then sleep 3; fi
START="am start-foreground-service -n io.elftrace.app/.core.McpServerService -a io.elftrace.app.mcp.START --ei port 8765"
as_root() {
  if [ "$(adb shell id -u | tr -d '\r')" = "0" ]; then
    adb shell "$1"
  else
    adb shell su -c "'$1'"
  fi
}
as_root "$START"
adb forward tcp:8765 tcp:8765
FORWARDED=1
ready=0
for _ in $(seq 1 60); do
  if curl -s -o /dev/null -X POST -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":0,"method":"ping"}' http://127.0.0.1:8765/mcp; then
    ready=1
    break
  fi
  sleep 2
done
if [ "$ready" != "1" ]; then
  echo "ERROR: the MCP server did not answer on 127.0.0.1:8765" >&2
  exit 1
fi
# The server asks for its token by default. It is read from the app's settings
# and passed in the environment, so it is in no command line, log or result.
PREFS=/data/data/io.elftrace.app/shared_prefs/mcp_server.xml
ELFTRACE_MCP_TOKEN=
for _ in $(seq 1 10); do
  ELFTRACE_MCP_TOKEN=$(as_root "cat $PREFS" 2>/dev/null | sed -n 's/.*name="token">\([0-9a-f]*\)<.*/\1/p')
  [ -n "$ELFTRACE_MCP_TOKEN" ] && break
  sleep 1
done
export ELFTRACE_MCP_TOKEN
if [ -n "${GITHUB_ACTIONS:-}" ] && [ -n "$ELFTRACE_MCP_TOKEN" ]; then
  echo "::add-mask::$ELFTRACE_MCP_TOKEN"
fi
BASE=$(adb shell pm path io.elftrace.app | head -1 | sed 's/^package://' | tr -d '\r')
APPLIBS="$(dirname "$BASE")/lib/arm64"
adb shell appops set io.elftrace.app MANAGE_EXTERNAL_STORAGE allow >/dev/null 2>&1 || true
adb shell "mkdir -p $WORK && cp $APPLIBS/libelftrace.so $APPLIBS/libnative_rt.so $WORK/"
for fixture in sample.apk sample.dex sample.hbc; do
  adb push "$FIXTURES/$fixture" "$WORK/$fixture" >/dev/null
done
adb shell "mkdir -p $HOME_DIR/plugins"
python3 "$HERE/device_smoke.py" --print-plugin | adb shell "cat > $PLUGIN"
status=0
python3 "$HERE/device_smoke.py" --lib-dir "$WORK" --json device_smoke.json "${@:2}" || status=$?
if [ "${UI_DISPLAY:-0}" != "none" ]; then
  python3 "$HERE/device_ui.py" --apk "$WORK/sample.apk" --display "${UI_DISPLAY:-0}" \
    --json device_ui.json || status=$?
fi
adb logcat -d -t 300 > logcat.txt || true
exit $status
