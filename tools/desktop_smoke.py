#!/usr/bin/env python3
"""Test a desktop elftrace-mcp archive as a user would have it.

    python3 tools/desktop_smoke.py elftrace-mcp-3.4.0-linux-x86_64.tar.gz

Unpacks it into an empty folder, starts it through a symlink with an
environment that names nothing of ELFTrace, and calls the tools that need the
files beside the program: Ghidra, plugins, signatures and the Hermes worker.
Exits 1 when a check fails.
"""

import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "elftrace-core" / "tests" / "fixtures"


class Server:
    def __init__(self, program: pathlib.Path, folder: pathlib.Path, *arguments: str):
        environment = {"PATH": os.environ["PATH"], "HOME": str(folder), "TMPDIR": str(folder)}
        self.process = subprocess.Popen(
            [str(program), *arguments], cwd=folder, env=environment, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.number = 0

    def request(self, method: str, params: dict) -> dict:
        self.number += 1
        message = {"jsonrpc": "2.0", "id": self.number, "method": method, "params": params}
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise AssertionError(f"the server ended: {self.process.stderr.read()[-500:]}")
            reply = json.loads(line)
            if reply.get("id") == self.number:
                assert "result" in reply, reply
                return reply["result"]

    def tool(self, name: str, **arguments) -> str:
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        text = result["content"][0]["text"]
        assert not result.get("isError"), f"{name}: {text[:300]}"
        return text

    def close(self) -> None:
        self.process.terminate()
        self.process.wait(10)


def checks(program: pathlib.Path, folder: pathlib.Path):
    server = Server(program, folder)
    try:
        info = server.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "desktop-smoke", "version": "1"}})["serverInfo"]
        tools = server.request("tools/list", {})["tools"]
        yield "starts", f"{info['name']} {info['version']}, {len(tools)} tools"

        library = str(FIXTURES / "jni_sample.so")
        symbols = json.loads(server.tool("list_symbols", path=library, filter="JNI_OnLoad"))["symbols"]
        address = next(symbol["address"] for symbol in symbols if symbol["defined"])
        code = server.tool("decompile", path=library, address=address)
        status = json.loads(server.tool("server_status"))
        helper = json.dumps(status.get("decompiler_helper") or status)
        assert "elftrace_decomp" in helper, f"the Ghidra helper is not in use: {helper[:400]}"
        assert "JNI_OnLoad" in code and "{" in code, code[:300]
        yield "decompiles with Ghidra", f"{len(code.splitlines())} lines"

        plugins = json.loads(server.tool("list_plugins"))
        assert plugins["count"] >= 21, plugins["count"]
        yield "has the plugins", f"{plugins['count']}"

        libraries = json.loads(server.tool("list_signatures"))
        names = [row["name"] for row in libraries["libraries"]]
        assert len(names) >= 4 and not any("error" in row for row in libraries["libraries"]), libraries
        yield "has the signature libraries", ", ".join(names)

        bundle = str(FIXTURES / "hermes" / "jsx_cycle_v98.hbc")
        functions = json.loads(server.tool("hbc_functions", path=bundle, limit=2))["functions"]
        code = server.tool("hbc_decompile", path=bundle, id=functions[0]["id"])
        assert code.strip(), "no JavaScript"
        yield "decompiles a Hermes bundle", f"{len(code.splitlines())} lines"
    finally:
        server.close()

    server = Server(program, folder, "--http", "127.0.0.1:0")
    try:
        address = re.search(r"http://\S+", server.process.stderr.readline()).group()
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "desktop-smoke", "version": "1"}}}).encode()
        request = urllib.request.Request(address, body, {
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
        with urllib.request.urlopen(request, timeout=20) as reply:
            assert reply.status == 200 and b"serverInfo" in reply.read()
        yield "serves HTTP", "initialize answered"
    finally:
        server.close()

    licenses = (program.resolve().parent / "THIRD-PARTY-LICENSES.txt").read_text()
    for name in ("unicorn-engine-sys", "capstone-sys", "Ghidra decompiler", "hbc-decomp"):
        assert name in licenses, f"{name} is not in the license list"
    yield "lists the licenses", f"{licenses.count('    License: ')} components"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="elftrace-desktop-") as name:
        folder = pathlib.Path(name)
        with tarfile.open(sys.argv[1]) as archive:
            archive.extractall(folder / "unpacked", filter="data")
        (package,) = (folder / "unpacked").iterdir()
        program = folder / "elftrace-mcp"
        program.symlink_to(package / "elftrace-mcp")
        (folder / "work").mkdir()
        try:
            for title, detail in checks(program, folder / "work"):
                print(f"ok   {title}: {detail}")
        except AssertionError as error:
            print(f"FAIL {error}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
