#!/usr/bin/env python3
"""Drive the app's screens on a device or emulator and check what they show.

Opens sample.apk through ACTION_VIEW, as a file manager would, walks the
package screen, and looks for the home-folder plugin in the Plugins tab. It
reads the screen with uiautomator and saves only the app's own texts.
tools/ci_device_smoke.sh runs it after device_smoke.py (it needs the files that
script puts in place).

  tools/device_ui.py --apk /storage/emulated/0/ELFTrace/ci-smoke/sample.apk
                     [--display N] [--json report.json]

--display runs it on another display (scrcpy --new-display makes one), so a
phone's own screen stays as it is. Exit status 0 only when every step passed.
"""
import argparse
import html
import json
import re
import subprocess
import sys
import time

APP = "io.elftrace.app"
DUMP = "/data/local/tmp/elftrace_ui.xml"
RESULTS = []


def adb(command, timeout=90):
    return subprocess.run(["adb", "shell", command], capture_output=True, text=True,
                          timeout=timeout).stdout


class Screen:
    def __init__(self, display):
        self.dump_flag = f"--display-id {display}" if display else ""
        self.input_flag = f"-d {display}" if display else ""
        self.start_flag = f"--display {display}" if display else ""
        size = re.findall(r"(\d+)x(\d+)", adb(f"wm size {self.input_flag}")) if display else []
        self.spare_spot = (int(size[-1][0]) // 5, int(size[-1][1]) - 50) if size else None

    def nodes(self):
        """(text, bounds) of everything the app shows; nothing from others."""
        xml = adb(f"rm -f {DUMP}; uiautomator dump {self.dump_flag} {DUMP} >/dev/null 2>&1; "
                  f"cat {DUMP}; rm -f {DUMP}")
        found = []
        for node in re.findall(r"<node [^>]*>", xml):
            def attr(name, node=node):
                hit = re.search(rf' {name}="([^"]*)"', node)
                return html.unescape(hit[1]) if hit else ""
            text = attr("text") or attr("content-desc")
            bounds = [int(n) for n in re.findall(r"\d+", attr("bounds"))]
            if attr("package") == APP and text:
                found.append((text, bounds))
            elif attr("resource-id") == "android:id/aerr_wait":
                self.keep_waiting(bounds)
        self.others = sorted(set(re.findall(r' package="([^"]*)"', xml)) - {APP})
        if not found and self.spare_spot:
            # uiautomator reads the display with the focus. When the phone's own
            # screen has it, a tap beside the system bar's buttons takes it back.
            adb(f"input {self.input_flag} tap {self.spare_spot[0]} {self.spare_spot[1]}")
        return found

    def keep_waiting(self, bounds):
        """Answer "X isn't responding" when X is another app, which a freshly
        booted emulator shows for its own System UI."""
        who = re.search(r"Application Not Responding: ([\w.]+)", adb("dumpsys window"))
        if who and who[1] == APP:
            raise AssertionError("ELFTrace is not responding")
        self.tap_at(bounds)

    def find(self, text, seconds=20, scroll=0):
        """The first node with this exact text, else one containing it."""
        end = time.time() + seconds
        while True:
            nodes = self.nodes()
            for match in (lambda t: t == text, lambda t: text in t):
                for shown, bounds in nodes:
                    if match(shown):
                        return bounds
            if scroll > 0:
                scroll -= 1
                self.scroll(nodes)
            elif time.time() > end:
                shown = " | ".join(t[:40] for t, _ in nodes) or (
                    "nothing from the app; in front: " + ", ".join(self.others))
                raise AssertionError(f"'{text}' is not on the screen: {shown[:600]}")
            time.sleep(0.5)

    def tap(self, text, **how):
        self.tap_at(self.find(text, **how))
        time.sleep(1)

    def tap_at(self, bounds):
        left, top, right, bottom = bounds
        adb(f"input {self.input_flag} tap {(left + right) // 2} {(top + bottom) // 2}")

    def scroll(self, nodes):
        height = max((b[3] for _, b in nodes), default=1000)
        width = max((b[2] for _, b in nodes), default=600)
        adb(f"input {self.input_flag} swipe {width // 2} {height * 3 // 4} "
            f"{width // 2} {height * 2 // 5} 400")

    def tap_tab(self, text, beside):
        """Taps a tab that a narrow screen may hide; the row scrolls sideways."""
        # To the end of the row first, then back to its start.
        for start, end in [(3, 1)] * 2 + [(1, 3)] * 3:
            nodes = self.nodes()
            hit = next((b for shown, b in nodes if shown == text), None)
            if hit:
                self.tap_at(hit)
                time.sleep(1)
                return
            row = next((b for shown, b in nodes if shown == beside), None)
            if row:
                y = (row[1] + row[3]) // 2
                width = max(b[2] for _, b in nodes)
                adb(f"input {self.input_flag} swipe {width * start // 4} {y} {width * end // 4} {y} 400")
            time.sleep(1)
        self.find(text, seconds=1)

    def back(self):
        adb(f"input {self.input_flag} keyevent 4")
        time.sleep(1)


def content_uri(path):
    """A content:// URI for a shared-storage file, as other apps send it."""
    adb(f"content call --uri content://media --method scan_file --arg {path}")
    for _ in range(20):
        name = path.rsplit("/", 1)[1]
        rows = adb("content query --uri content://media/external/file "
                   f"--projection _id:_data --where \"_display_name='{name}'\"")
        for row in rows.splitlines():
            hit = re.search(r"_id=(\d+), _data=(.*)$", row.strip())
            if hit and hit[2] == path:
                return f"content://media/external/file/{hit[1]}"
        time.sleep(1)
    raise AssertionError(f"the media store does not know {path}")


def step(name, action):
    started = time.time()
    try:
        detail, ok = action(), True
    except Exception as e:  # noqa: BLE001 - every failure is a result
        detail, ok = str(e), False
    RESULTS.append({"check": name, "ok": ok, "detail": detail,
                    "seconds": round(time.time() - started, 2)})
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", required=True)
    ap.add_argument("--display", type=int, default=0)
    ap.add_argument("--json")
    a = ap.parse_args()
    ui = Screen(a.display)

    def open_package():
        uri = content_uri(a.apk)
        adb(f"am force-stop {APP}")
        out = adb(f"am start {ui.start_flag} -W -a android.intent.action.VIEW -d {uri} "
                  f"-t application/vnd.android.package-archive -n {APP}/.AppActivity")
        assert "Error" not in out, out
        ui.tap("Open Package", seconds=60)
        ui.find("About")
        for text in ("Not signed", "BYTECODE", "libjni_sample.so"):
            ui.find(text, scroll=6)
        return "signature, bytecode and libraries shown"

    def browse():
        ui.tap("Classes")
        ui.find("classes")
        ui.tap("WindowLayout$Companion")
        ui.find("Methods (")
        ui.tap("<init>")
        ui.find("return-void")
        ui.tap("Object.<init>()")
        ui.tap("Find Uses")
        ui.find("invoke-direct")
        ui.back()
        ui.find("return-void")
        ui.back()
        ui.find("Methods (")
        return "class, code, uses and back"

    def declared():
        ui.tap_tab("Components", beside="Classes")
        ui.find("Reachable 2")
        ui.tap("MainActivity")
        ui.find("fixture://open")
        ui.tap_tab("Resources", beside="Components")
        ui.find("string/app_name")
        ui.find("ELFTrace fixture")
        return "a reachable activity with its link, and a named string"

    def security():
        ui.tap_tab("About", beside="Components")
        ui.tap("libjni_sample.so", scroll=6)
        ui.tap("Analysis", seconds=60)
        ui.find("Security radar")
        ui.tap_tab("Security", beside="Strings")
        ui.find("Entropy of the whole file")
        ui.find(".text", scroll=6)
        return "the tools, a verdict and the entropy per section"

    def plugins():
        ui.tap("Plugins")
        ui.find("CI home folder plugin", scroll=40)
        return "the home-folder plugin is listed"

    def settings():
        ui.tap("Files")
        ui.tap("Settings")
        ui.find("Dark theme")
        ui.find("MCP Server")
        ui.tap("Updates")
        ui.find("Check for updates")
        ui.find("Notify me about new versions", scroll=4)
        ui.find("Changelog", scroll=3)
        ui.tap("About")
        ui.find("Documentation", scroll=3)
        ui.find("Licenses", scroll=6)
        ui.tap("Close")
        return "General, Updates and About tabs shown"

    ok = step("open an APK from another app on the package screen", open_package)
    if ok:
        step("browse from a class to its code and to a use", browse)
        step("show what the package declares and names", declared)
        step("list the tools for its library and check it on the Security tab", security)
    step("the Plugins tab loads plugins from the home folder", plugins)
    step("the Settings dialog shows its tabs and links", settings)
    step("the app is still running", lambda: adb(f"pidof {APP}").strip() or 1 / 0)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(RESULTS, f, indent=1)
    failed = [r for r in RESULTS if not r["ok"]]
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
