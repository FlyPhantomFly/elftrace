#!/usr/bin/env python3
"""List what the desktop elftrace-mcp is made of, with every license text.

    python3 tools/third_party_licenses.py --ghidra GHIDRA_CHECKOUT > FILE

Covers the crates linked into the program on this machine (from `cargo
metadata`), the C libraries some of them bring along (Capstone, Unicorn) and
Ghidra's decompiler. Fails when a component has neither a license text nor a
license name, so nothing goes out unlisted.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys

CORE = pathlib.Path(__file__).resolve().parent.parent / "elftrace-core"
LICENSE_FILE = re.compile(r"(licen[sc]e|copying|copyright|notice|unlicense)", re.I)


def host() -> str:
    text = subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout
    return next(line[6:] for line in text.splitlines() if line.startswith("host: "))


def crates() -> list:
    """The packages in the normal dependency tree of the engine."""
    command = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", host()]
    data = json.loads(subprocess.run(command, cwd=CORE, check=True, capture_output=True, text=True).stdout)
    nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
    seen, todo = set(), [data["resolve"]["root"]]
    while todo:
        package = todo.pop()
        if package in seen:
            continue
        seen.add(package)
        for dep in nodes[package]["deps"]:
            # Build scripts and tests are not in the program.
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    seen.discard(data["resolve"]["root"])
    return sorted((p for p in data["packages"] if p["id"] in seen), key=lambda p: p["name"])


def texts(folder: pathlib.Path) -> list:
    """License files in a crate and in the C sources it carries."""
    found = [p for p in sorted(folder.iterdir()) if p.is_file() and LICENSE_FILE.match(p.name)]
    for part in ("capstone", "unicorn"):
        if (folder / part).is_dir():
            found += [p for p in sorted((folder / part).iterdir()) if p.is_file() and LICENSE_FILE.match(p.name)]
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ghidra", type=pathlib.Path, required=True, help="checkout with LICENSE and NOTICE")
    options = parser.parse_args()

    listed, users, problems = [], {}, []

    def add(name: str, license_name: str, source: str, files: list) -> None:
        listed.append(f"{name}\n    License: {license_name or 'see the text below'}\n    Source:  {source}")
        if not files and not license_name:
            problems.append(f"{name}: no license found")
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                users.setdefault(text, []).append(f"{name} ({file.name})")

    for package in crates():
        name = f"{package['name']} {package['version']}"
        source = package["source"] or ""
        if source.startswith("registry+"):
            source = f"https://crates.io/crates/{package['name']}/{package['version']}"
        folder = pathlib.Path(package["manifest_path"]).parent
        files = texts(folder)
        if not files:  # a workspace member: the text is at its root
            files = texts(folder.parent) or texts(folder.parent.parent)
        add(name, package["license"], source.removeprefix("git+"), files)
    commit = subprocess.run(["git", "-C", str(options.ghidra), "rev-parse", "HEAD"],
                            check=True, capture_output=True, text=True).stdout.strip()
    add("Ghidra decompiler", "Apache-2.0",
        f"https://github.com/NationalSecurityAgency/ghidra/tree/{commit}",
        [options.ghidra / "LICENSE", options.ghidra / "NOTICE"])

    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print("elftrace-mcp is under the MIT license (LICENSE). It contains the following")
    print("components under their own licenses. The texts follow the list.\n")
    print("\n".join(listed))
    for text, names in users.items():
        print("\n" + "=" * 78)
        print("\n".join(names))
        print("=" * 78 + "\n")
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
