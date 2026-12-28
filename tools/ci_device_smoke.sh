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
# The app stores its MCP token encrypted, so the run cannot read it. It puts
# server settings of its own in place (a throwaway token, the default home
# folder, loopback only, read and write) and the user's settings back afterwards.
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
PREFS=/data/data/io.elftrace.app/shared_prefs/mcp_server.xml
BACKUP=$PREFS.ci-smoke
# "saved" when the user's settings are in BACKUP, "made" when there were none.
SETTINGS=
WAS_RUNNING=0
START="am start-foreground-service -n io.elftrace.app/.core.McpServerService -a io.elftrace.app.mcp.START"
# The service is not exported, so it is started from a root shell: adbd as
# root on an emulator, su on a rooted phone. Standard input reaches the command.
as_root() {
  if [ "$(adb shell id -u </dev/null | tr -d '\r')" = "0" ]; then
    adb shell "$1"
  else
    adb shell su -c "'$1'"
  fi
}
# shellcheck disable=SC2317,SC2329  # run by the trap; the code depends on the version
cleanup() {
  adb shell "rm -rf $WORK $PLUGIN" >/dev/null 2>&1 || true
  if [ -n "$SETTINGS" ]; then
    adb shell am force-stop io.elftrace.app >/dev/null 2>&1 || true
    if [ "$SETTINGS" = "saved" ]; then
      # Test first: a redirect from a missing backup would leave an empty file
      # owned by root, which the app cannot use.
      as_root "test -f $BACKUP && cat $BACKUP > $PREFS && rm -f $BACKUP" </dev/null ||
        echo "ERROR: the MCP settings were not put back; they are in $BACKUP" >&2
    else
      as_root "rm -f $PREFS" </dev/null || true
    fi
    if [ "$WAS_RUNNING" = "1" ]; then
      as_root "$START" </dev/null >/dev/null 2>&1 || true
    fi
  fi
  if [ "$FORWARDED" = "1" ]; then
    adb forward --remove tcp:8765 >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
adb install -r "$APK"
# Read whole: under pipefail a "grep -q" that stops early fails the pipe.
rooted=$(adb root 2>/dev/null || true)
if [ -n "$rooted" ] && [[ "$rooted" != *cannot* ]]; then sleep 3; fi
services=$(adb shell dumpsys activity services io.elftrace.app)
if [[ "$services" == *McpServerService* ]]; then
  WAS_RUNNING=1
fi
adb shell am force-stop io.elftrace.app
# A run that was killed before its clean-up left the user's settings here.
if as_root "test -f $BACKUP" </dev/null; then
  as_root "cat $BACKUP > $PREFS && rm -f $BACKUP" </dev/null
fi
if ! as_root "test -f $PREFS" </dev/null; then
  # The app makes its own settings file, so it has the owner and label the
  # app can read.
  as_root "$START" </dev/null
  for _ in $(seq 1 20); do
    as_root "test -f $PREFS" </dev/null && break
    sleep 1
  done
  adb shell am force-stop io.elftrace.app
  as_root "test -f $PREFS" </dev/null
  SETTINGS=made
else
  as_root "cp $PREFS $BACKUP" </dev/null
  SETTINGS=saved
fi
# The token is in the environment and on a pipe, never in a command line, log
# or result.
ELFTRACE_MCP_TOKEN=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
export ELFTRACE_MCP_TOKEN
if [ -n "${GITHUB_ACTIONS:-}" ]; then
  echo "::add-mask::$ELFTRACE_MCP_TOKEN"
fi
printf '%s\n' "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>" '<map>' \
  "    <string name=\"token\">$ELFTRACE_MCP_TOKEN</string>" \
  '    <boolean name="token_required" value="true" />' \
  '    <boolean name="lan" value="false" />' \
  '</map>' | as_root "cat > $PREFS && rm -f $PREFS.bak"
as_root "$START --ei port 8765" </dev/null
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
BASE=$(adb shell pm path io.elftrace.app | head -1 | sed 's/^package://' | tr -d '\r')
APPLIBS="$(dirname "$BASE")/lib/arm64"
# As root: some makers refuse this from the plain shell, and a new install
# then cannot read the files copied for it.
as_root "appops set --uid io.elftrace.app MANAGE_EXTERNAL_STORAGE allow" </dev/null >/dev/null 2>&1 || true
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
