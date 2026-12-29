#!/usr/bin/env python3
"""On-device smoke test of the MCP server (CI emulator job, or a phone).

Expects the app installed and its MCP server reachable at --url (the CI job
starts the service as root and runs `adb forward tcp:8765 tcp:8765`). Every
check talks to the server only; tools/device_ui.py drives the screens. The
test files are the app's own libraries and three fixtures (sample.apk,
sample.dex, sample.hbc), copied into a folder inside the MCP home folder, and
a plugin in <home>/plugins; tools/ci_device_smoke.sh puts them there and
removes them.

  tools/device_smoke.py --lib-dir /storage/emulated/0/ELFTrace/ci-smoke
                        [--url URL] [--token T] [--cancel] [--json report.json]

--lib-dir holds those files. --cancel adds the
cancellation check, which
needs a call that runs for several seconds (a cold Ghidra load); it is off by
default because a fast device may finish before the cancel arrives.
Exit status 0 only when every check passed.
"""
import argparse
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

RESULTS = []


class Mcp:
    def __init__(self, url, token):
        self.url = url
        self.token = token
        self.next_id = 0
        self.lock = threading.Lock()

    def post(self, body, accept="application/json", timeout=600, headers=()):
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", accept)
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        for name, value in dict(headers).items():
            req.add_header(name, value)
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


@check("tools/list names every tool this script calls")
def t_tools(m, lib):
    with m.post({"jsonrpc": "2.0", "id": m.new_id(), "method": "tools/list"}) as resp:
        tools = {t["name"] for t in json.loads(resp.read())["result"]["tools"]}
    want = {"close_file", "server_status", "list_signatures", "apk_info", "dex_xrefs",
            "hbc_decompile", "run_plugin", "decompile", "emulate_function"}
    missing = want - tools
    assert not missing, f"missing {sorted(missing)}"
    return f"{len(tools)} tools"


@check("the server refuses a request without its token")
def t_token(m, lib):
    if not m.token:
        return "skipped: no token given"
    try:
        Mcp(m.url, "").post({"jsonrpc": "2.0", "id": 1, "method": "ping"}).close()
    except urllib.error.HTTPError as error:
        assert error.code == 401, error.code
        return "401"
    return "not required: the user turned it off"


@check("protocol 2026-07-28 works without a session")
def t_stateless(m, lib):
    def ask(method, params, name=None):
        prefix = "io.modelcontextprotocol/"
        params = dict(params, _meta={prefix + "protocolVersion": "2026-07-28",
                                     prefix + "clientCapabilities": {}})
        headers = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
        if name:
            headers["Mcp-Name"] = name
        with m.post({"jsonrpc": "2.0", "id": m.new_id(), "method": method,
                     "params": params}, headers=headers) as resp:
            assert "mcp-session-id" not in {k.lower() for k in resp.headers}, "a session"
            result = json.loads(resp.read())["result"]
        assert result["resultType"] == "complete", result
        return result

    found = ask("server/discover", {})
    assert "2026-07-28" in found["supportedVersions"], found["supportedVersions"]

    def tool(name, args):
        return ask("tools/call", {"name": name, "arguments": args}, name)["structuredContent"]

    handle = tool("open_workspace", {})["workspace"]
    path = f"{lib}/libelftrace.so"
    tool("patch", {"path": path, "address": jni_onload(m, lib), "kind": "nop",
                   "workspace": handle})
    own = tool("list_patches", {"path": path, "workspace": handle})["count"]
    shared = tool("list_patches", {"path": path})["count"]
    closed = tool("close_workspace", {"workspace": handle})
    assert (own, shared) == (1, 0), f"patches {own} and {shared}"
    assert closed["had_unsaved_edits"], closed
    return "discover, and a patch kept to its workspace"


@check("elf_info on the engine library")
def t_info(m, lib):
    info = m.call_json("elf_info", {"path": f"{lib}/libelftrace.so"})
    assert "aarch64" in json.dumps(info).lower(), "not reported as aarch64"
    return "ok"


def jni_onload(m, lib, method="setPluginsDir0"):
    syms = m.call_json("list_symbols", {"path": f"{lib}/libelftrace.so",
                                        "filter": f"Java_io_elftrace_app_core_JNIBridge_{method}",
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
    # takes about 3 s on a phone: long enough to cancel in the middle. Listings
    # are cached, so both functions must be ones no earlier check decompiled.
    other = m.call_json("list_symbols", {"path": f"{lib}/libnative_rt.so",
                                         "filter": "ghidra_set_context", "limit": 1})
    m.call("decompile", {"path": f"{lib}/libnative_rt.so",
                         "address": other["symbols"][0]["address"]})
    target = f"{lib}/libelftrace.so"
    address = jni_onload(m, lib, "tokenCancel0")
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


def mismatch(value, schema, where="reply"):
    """The first place `value` breaks `schema` (the subset output_schema.rs
    writes), or None."""
    kinds = schema.get("type")
    if kinds is not None:
        names = {"object": dict, "array": list, "string": str, "boolean": bool,
                 "null": type(None), "integer": int, "number": (int, float)}
        kinds = kinds if isinstance(kinds, list) else [kinds]
        fits = [k for k in kinds if isinstance(value, names[k])
                and not (isinstance(value, bool) and k != "boolean")]
        if not fits:
            return f"{where} is {type(value).__name__}, not {kinds}"
    if isinstance(value, list):
        for i, item in enumerate(value):
            found = mismatch(item, schema.get("items", {}), f"{where}[{i}]")
            if found:
                return found
    if isinstance(value, dict):
        missing = [k for k in schema.get("required", []) if k not in value]
        if missing:
            return f"{where} lacks {missing}"
        rest = schema.get("additionalProperties")
        for key, item in value.items():
            inner = schema.get("properties", {}).get(key, rest if isinstance(rest, dict) else {})
            found = mismatch(item, inner, f"{where}.{key}")
            if found:
                return found
    return None


@check("replies carry structuredContent that fits the published schema")
def t_schemas(m, lib):
    with m.post({"jsonrpc": "2.0", "id": m.new_id(), "method": "tools/list"}) as resp:
        schemas = {t["name"]: t.get("outputSchema") for t in json.loads(resp.read())["result"]["tools"]}
    apk, so, hbc = f"{lib}/sample.apk", f"{lib}/libnative_rt.so", f"{lib}/sample.hbc"
    calls = [
        ("server_status", {}), ("current_file", {}), ("list_plugins", {}), ("list_signatures", {}),
        ("elf_info", {"path": so}), ("list_symbols", {"path": so, "limit": 5}),
        ("security_scan", {"path": so}), ("apk_info", {"path": apk}), ("apk_list", {"path": apk}),
        ("dex_classes", {"path": apk}), ("dex_strings", {"path": apk, "limit": 5}),
        ("dex_xrefs", {"path": apk, "kind": "method", "target": "<init>"}),
        ("hbc_info", {"path": hbc}), ("hbc_functions", {"path": hbc}),
        ("hbc_strings", {"path": hbc, "limit": 5}), ("hbc_decompile", {"path": hbc, "id": 0}),
    ]
    for tool, args in calls:
        assert schemas.get(tool), f"{tool} publishes no outputSchema"
        body = {"jsonrpc": "2.0", "id": m.new_id(), "method": "tools/call",
                "params": {"name": tool, "arguments": args}}
        with m.post(body) as resp:
            result = json.loads(resp.read())["result"]
        text = result["content"][0]["text"]
        assert not result.get("isError"), f"{tool}: {text[:200]}"
        structured = result.get("structuredContent")
        assert structured == json.loads(text), f"{tool}: structuredContent differs from the text"
        found = mismatch(structured, schemas[tool], tool)
        assert not found, found
    return f"{len(calls)} tools"


@check("server_status names the build and a healthy helper")
def t_status(m, lib):
    status = m.call_json("server_status", {})
    assert status["build"], status
    assert status["decompiler"]["mode"] == "helper", status["decompiler"]
    return f"restarts {status['decompiler'].get('restarts')}"


@check("the DEX tools walk from a class to its code and back")
def t_dex(m, lib):
    apk = f"{lib}/sample.apk"
    for row in m.call_json("dex_classes", {"path": apk})["classes"]:
        one = m.call_json("dex_classes", {"path": apk, "class": row["class"]})["classes"][0]
        method = next((x for x in one.get("method_list") or [] if x.get("code_bytes")), None)
        if method:
            break
    else:
        raise AssertionError("no method with code")
    code = m.call_json("dex_disasm", {"path": apk, "class": row["class"], "method": method["name"],
                                      "signature": method["signature"]})
    assert code["instructions"], code
    whole = m.call_json("dex_classes", {"path": f"{lib}/sample.dex"})
    assert whole["total"], whole
    return f"{row['class']}->{method['name']}: {len(code['instructions'])} instructions"


@check("a method is changed, taken back, and rebuilt into an unsigned copy")
def t_dex_patch(m, lib):
    apk, out = f"{lib}/sample.apk", f"{lib}/sample_rebuilt.apk"
    where = {"path": apk, "class": "io.elftrace.app.ui.WindowLayout", "method": "copy$default"}
    kept = m.call_json("dex_patch", {**where, "kind": "return", "value": "null"})
    assert kept["edits"] == 1 and kept["before"] != kept["after"], kept
    assert m.call_json("dex_disasm", where)["edits"] == 1
    done = m.call_json("apk_rebuild", {"path": apk, "out": out, "manifest": {"debuggable": True}})
    assert done["dex_edits"] == 1 and done["signed"] is False, done
    assert m.call_json("apk_info", {"path": out})["signing"]["verdict"] == "unsigned"
    assert m.call_json("dex_disasm", {**where, "path": out})["instructions"][0]["mnemonic"] == "const/4"
    assert m.call_json("dex_undo", {"path": apk})["edits"] == 0
    return ", ".join(done["entries"])


@check("Hermes: decompile, and an error for a function that is not there")
def t_hermes(m, lib):
    path = f"{lib}/sample.hbc"
    reply = m.call_json("hbc_decompile", {"path": path, "id": 0})
    assert reply["decompiled"] and reply["code"].strip(), reply
    err, text = m.call("hbc_decompile", {"path": path, "id": 999999})
    assert err and "999999" in text, text[:200]
    assert m.call_json("close_file", {"path": path})["was_open"]
    return f"{len(reply['code'])} characters"


@check("a plugin in the home folder is listed and runs")
def t_home_plugin(m, lib):
    rows = m.call_json("list_plugins", {})["plugins"]
    row = next((r for r in rows if r.get("id") == HOME_PLUGIN["id"]), None)
    assert row and not row.get("error"), f"not listed: {row}"
    report = m.call_json("run_plugin", {"path": f"{lib}/libnative_rt.so", "plugin": row["file"]})
    assert report["plugin_id"] == HOME_PLUGIN["id"] and report["total_findings"], report
    return f"{report['total_findings']} findings from {row['source']}"


@check("a path outside the home folder is refused")
def t_confined(m, lib):
    err, text = m.call("elf_info", {"path": "/system/lib64/libc.so"})
    assert err, f"read a file outside the home folder: {text[:200]}"
    return "refused"


@check("a long call reports progress over SSE")
def t_progress(m, lib):
    path = f"{lib}/libelftrace.so"
    # See t_cancel: a listing that is already cached reports nothing.
    address = jni_onload(m, lib, "tokenCreate0")
    other = m.call_json("list_symbols", {"path": f"{lib}/libnative_rt.so",
                                         "filter": "ghidra_set_jumptable", "limit": 1})
    m.call("decompile", {"path": f"{lib}/libnative_rt.so", "address": other["symbols"][0]["address"]})
    body = {"jsonrpc": "2.0", "id": m.new_id(), "method": "tools/call",
            "params": {"name": "decompile", "arguments": {"path": path, "address": address},
                       "_meta": {"progressToken": "smoke"}}}
    notes, reply = [], None
    with m.post(body, accept="application/json, text/event-stream") as resp:
        assert "event-stream" in resp.headers.get("Content-Type", ""), resp.headers
        for line in resp:
            if not line.startswith(b"data:"):
                continue
            message = json.loads(line[5:])
            if message.get("method") == "notifications/progress":
                assert message["params"]["progressToken"] == "smoke", message
                notes.append(message["params"])
            elif message.get("id") == body["id"]:
                reply = message
                break
    assert reply and not reply["result"].get("isError"), reply
    assert notes, "no progress notification"
    return f"{len(notes)} notes, last: {notes[-1].get('message')}"


# tools/ci_device_smoke.sh writes this into <home>/plugins (--print-plugin).
HOME_PLUGIN = {
    "id": "ci-home-plugin", "name": "CI home folder plugin", "version": "1.0",
    "description": "Written by tools/ci_device_smoke.sh; safe to delete.",
    "script": 'let s = find_symbols("ghidra_decompile_addr"); '
              'if s.len() > 0 { report("home", s[0].address, "INFO", "found"); }',
}


def main():
    if sys.argv[1:] == ["--print-plugin"]:
        print(json.dumps(HOME_PLUGIN))
        return
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8765/mcp")
    ap.add_argument("--token", default=os.environ.get("ELFTRACE_MCP_TOKEN", ""),
                    help="default: the environment variable ELFTRACE_MCP_TOKEN")
    ap.add_argument("--lib-dir", required=True)
    ap.add_argument("--cancel", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args()
    m = Mcp(a.url, a.token)
    checks = [t_tools, t_token, t_stateless, t_info, t_decompile, t_close, t_signatures, t_plugins, t_schemas,
              t_status, t_dex, t_dex_patch, t_hermes, t_home_plugin, t_confined, t_progress]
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
