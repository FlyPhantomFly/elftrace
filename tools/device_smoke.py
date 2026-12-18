#!/usr/bin/env python3
"""On-device smoke test of the MCP server (CI emulator job, or a phone).

Expects the app installed and its MCP server reachable at --url (the CI job
starts the service as root and runs `adb forward tcp:8765 tcp:8765`). Every
check talks to the server only. The test files are the app's own
libraries, copied into a folder inside the MCP home folder, the only place
the server reads (tools/ci_device_smoke.sh does the copying).

  tools/device_smoke.py --lib-dir /storage/emulated/0/ELFTrace/ci-smoke
                        [--url URL] [--token T] [--cancel] [--json report.json]

--lib-dir holds libelftrace.so and libnative_rt.so. --cancel adds the
cancellation check, which
needs a call that runs for several seconds (a cold Ghidra load); it is off by
default because a fast device may finish before the cancel arrives.
Exit status 0 only when every check passed.
"""
import argparse
import json
import sys
import threading
import time
import urllib.request

RESULTS = []


class Mcp:
    def __init__(self, url, token):
        self.url = url
        self.token = token
        self.next_id = 0
        self.lock = threading.Lock()

    def post(self, body, accept="application/json", timeout=600):
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", accept)
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        return urllib.request.urlopen(req, timeout=timeout)

    def new_id(self):
        with self.lock:
            self.next_id += 1
            return self.next_id

    def call(self, name, args, timeout=600, rid=None):
        rid = rid or self.new_id()
        body = {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                "params": {"name": name, "arguments": args}}
        with self.post(body, timeout=timeout) as resp:
            reply = json.loads(resp.read())
        result = reply.get("result") or {}
        text = (result.get("content") or [{}])[0].get("text", "")
        return bool(result.get("isError")), text

    def call_json(self, name, args, timeout=600):
        err, text = self.call(name, args, timeout)
        if err:
            raise AssertionError(f"{name} failed: {text[:300]}")
        return json.loads(text)


def check(name):
    def wrap(fn):
        def run(*a):
            started = time.time()
            try:
                detail = fn(*a)
                RESULTS.append({"check": name, "ok": True, "detail": detail,
                                "seconds": round(time.time() - started, 2)})
                print(f"PASS {name}: {detail}")
            except Exception as e:  # noqa: BLE001 - every failure is a result
                RESULTS.append({"check": name, "ok": False, "detail": str(e),
                                "seconds": round(time.time() - started, 2)})
                print(f"FAIL {name}: {e}")
        return run
    return wrap


@check("tools/list has the 3.1 tools")
def t_tools(m, lib):
    with m.post({"jsonrpc": "2.0", "id": m.new_id(), "method": "tools/list"}) as resp:
        tools = {t["name"] for t in json.loads(resp.read())["result"]["tools"]}
    want = {"close_file", "server_status", "list_signatures"}
    missing = want - tools
    assert not missing, f"missing {sorted(missing)}"
    return f"{len(tools)} tools"


@check("elf_info on the engine library")
def t_info(m, lib):
    info = m.call_json("elf_info", {"path": f"{lib}/libelftrace.so"})
    assert "aarch64" in json.dumps(info).lower(), "not reported as aarch64"
    return "ok"


def jni_onload(m, lib):
    syms = m.call_json("list_symbols", {"path": f"{lib}/libelftrace.so",
                                        "filter": "Java_io_elftrace_app_core_JNIBridge_setPluginsDir0",
                                        "limit": 5})
    rows = syms.get("symbols") or syms.get("items") or []
    assert rows, "no JNIBridge symbol found"
    return rows[0]["address"]


@check("decompile pages and the decompiler mode")
def t_decompile(m, lib):
    address = jni_onload(m, lib)
    err, text = m.call("decompile", {"path": f"{lib}/libelftrace.so", "address": address,
                                     "line_limit": 5})
    assert not err, text[:300]
    assert "line_offset" in text or "; end" in text, "no paging marker"
    status = m.call_json("server_status", {})
    mode = status["decompiler"]["mode"]
    return f"paged; decompiler {mode}"


@check("patch, then close_file discards it")
def t_close(m, lib):
    path = f"{lib}/libelftrace.so"
    address = jni_onload(m, lib)
    patched = m.call_json("patch", {"path": path, "address": address, "kind": "nop"})
    assert patched, "patch returned nothing"
    closed = m.call_json("close_file", {"path": path})
    discarded = sum(c.get("discarded_patches", 0) for c in closed.get("closed", []))
    assert closed.get("was_open") and discarded >= 1, json.dumps(closed)
    patches = m.call_json("list_patches", {"path": path})
    assert not (patches.get("patches") or []), "patch survived close_file"
    return f"discarded {discarded}"


@check("bundled signature library names libc++ in libnative_rt.so")
def t_signatures(m, lib):
    listed = m.call_json("list_signatures", {})
    assert listed["count"] >= 1, "no bundled signature libraries"
    found = m.call_json("identify_functions", {"path": f"{lib}/libnative_rt.so",
                                               "signatures": "libcxx-ndk", "limit": 3})
    assert found["matched"] > 0, json.dumps(found)[:300]
    return f"{listed['count']} libraries, {found['matched']} matched"


@check("plugins: bundled list and new script functions")
def t_plugins(m, lib):
    listed = m.call_json("list_plugins", {})
    assert listed["count"] >= 21, f"only {listed['count']} plugins"
    script = ('let s = find_symbols("JNI_OnLoad"); if s.len() > 0 { let a = s[0].address; '
              'let f = function_at(a); let b = read_bytes(a, 4); '
              'report("probe", a, "INFO", f.name + " " + b.len().to_string() + " " + read_u8(a).to_string()); }')
    manifest = {"id": "ci-probe", "name": "CI probe", "script": script}
    report = m.call_json("run_plugin", {"path": f"{lib}/libelftrace.so",
                                        "plugin": json.dumps(manifest)})
    findings = report.get("findings") or []
    assert findings and " 4 " in findings[0]["description"], json.dumps(report)[:300]
    return f"{listed['count']} plugins; {findings[0]['description']}"


@check("cancellation stops a running call")
def t_cancel(m, lib):
    # Ghidra holds one image. Decompiling in libnative_rt.so first means the
    # next libelftrace.so call has to rebuild and reload a 17 MB image, which
    # takes about 3 s on a phone: long enough to cancel in the middle.
    other = m.call_json("list_symbols", {"path": f"{lib}/libnative_rt.so",
                                         "filter": "ghidra_decompile_addr", "limit": 1})
    m.call("decompile", {"path": f"{lib}/libnative_rt.so",
                         "address": other["symbols"][0]["address"]})
    target = f"{lib}/libelftrace.so"
    address = jni_onload(m, lib)
    rid = 9_000_001
    out = {}

    def slow():
        out["reply"] = m.call("decompile", {"path": target, "address": address}, rid=rid)
    worker = threading.Thread(target=slow)
    worker.start()
    time.sleep(0.8)
    m.post({"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": rid, "reason": "ci"}}).read()
    started = time.time()
    worker.join(120)
    err, text = out.get("reply", (False, ""))
    assert err and "cancel" in text.lower(), f"not cancelled: {text[:200]}"
    status = m.call_json("server_status", {})
    assert not status["running"] or all(r["id"] != str(rid) for r in status["running"]), status
    return f"cancelled, reply {time.time() - started:.1f}s after the cancel"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8765/mcp")
    ap.add_argument("--token", default="")
    ap.add_argument("--lib-dir", required=True)
    ap.add_argument("--cancel", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args()
    m = Mcp(a.url, a.token)
    checks = [t_tools, t_info, t_decompile, t_close, t_signatures, t_plugins]
    if a.cancel:
        checks.append(t_cancel)
    for c in checks:
        c(m, a.lib_dir.rstrip("/"))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(RESULTS, f, indent=1)
    failed = [r for r in RESULTS if not r["ok"]]
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
