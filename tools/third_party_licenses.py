#!/usr/bin/env python3
"""List what the desktop elftrace-mcp or the app is made of, with every license text.

    python3 tools/third_party_licenses.py --ghidra GHIDRA_CHECKOUT > FILE
    python3 tools/third_party_licenses.py --android --ghidra GHIDRA_CHECKOUT \\
        > app/src/main/assets/licenses.txt
    python3 tools/third_party_licenses.py --android --check app/src/main/assets/licenses.txt

Covers the crates linked into the program on this machine (from `cargo
metadata`), the C libraries some of them bring along (Capstone, Unicorn) and
Ghidra's decompiler; with --android the crates of the arm64 engine and the
libraries Gradle packs. --check only compares the components with a file
written earlier (CI does, so an update cannot leave the app's list behind).
Fails when a component has neither a license text nor a
license name, so nothing goes out unlisted.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys

CORE = pathlib.Path(__file__).resolve().parent.parent / "elftrace-core"
# Group prefixes of the app's Java and Kotlin libraries and their licenses. A
# new group fails until someone looks up its license.
JAVA_LICENSES = {
    "androidx.": "Apache-2.0",
    "org.jetbrains": "Apache-2.0",
    "com.google.code.gson": "Apache-2.0",
    "com.google.guava": "Apache-2.0",
    "com.google.errorprone": "Apache-2.0",
    "org.jspecify": "Apache-2.0",
    "com.android.tools": "Apache-2.0",
    "io.github.vova7878": "MIT",
    "org.antlr": "BSD-3-Clause",
}
LICENSE_FILE = re.compile(r"(licen[sc]e|copying|copyright|notice|unlicense)", re.I)


def host() -> str:
    text = subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout
    return next(line[6:] for line in text.splitlines() if line.startswith("host: "))


def java_libraries() -> list:
    """`group:name version` of what Gradle packs into the release APK."""
    found = set()
    for configuration in ("releaseRuntimeClasspath", "coreLibraryDesugaring"):
        command = ["./gradlew", "-q", ":app:dependencies", "--configuration", configuration]
        text = subprocess.run(command, cwd=CORE.parent, check=True, capture_output=True, text=True).stdout
        for name, asked, used in re.findall(r"--- ([\w.-]+:[\w.-]+)(?::(\S+))?(?: -> (\S+))?", text):
            if asked or used:
                found.add(f"{name} {(used or asked).split(':')[-1]}")
    if not found:
        sys.exit("Gradle listed no libraries")
    return sorted(found)


def crates(target: str) -> list:
    """The packages in the normal dependency tree of the engine."""
    command = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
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
    parser.add_argument("--ghidra", type=pathlib.Path, help="checkout with LICENSE and NOTICE")
    parser.add_argument("--android", action="store_true", help="the app instead of the desktop server")
    parser.add_argument("--check", type=pathlib.Path, help="compare with this file instead of writing one")
    options = parser.parse_args()
    if not (options.ghidra or options.check):
        parser.error("--ghidra is needed to write the texts")

    listed, users, problems = [], {}, []

    def add(name: str, license_name: str, source: str, files: list) -> None:
        listed.append(f"{name}\n    License: {license_name or 'see the text below'}\n    Source:  {source}")
        if not files and not license_name:
            problems.append(f"{name}: no license found")
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                users.setdefault(text, []).append(f"{name} ({file.name})")

    for package in crates("aarch64-linux-android" if options.android else host()):
        name = f"{package['name']} {package['version']}"
        source = package["source"] or ""
        if source.startswith("registry+"):
            source = f"https://crates.io/crates/{package['name']}/{package['version']}"
        folder = pathlib.Path(package["manifest_path"]).parent
        files = texts(folder)
        if not files:  # a workspace member: the text is at its root
            files = texts(folder.parent) or texts(folder.parent.parent)
        add(name, package["license"], source.removeprefix("git+"), files)
    for library in java_libraries() if options.android else []:
        group = library.split(":")[0]
        license_name = next((name for prefix, name in JAVA_LICENSES.items() if group.startswith(prefix)), None)
        if license_name is None:
            problems.append(f"{library}: look up its license and add the group")
            license_name = ""
        add(library, license_name, f"Maven, group {group}", [])
    if options.check:
        written = options.check.read_text(encoding="utf-8").split("\n" + "=" * 78)[0]
        have = set(re.findall(r"(?m)^(\S.*)\n    License:", written)) - {"Ghidra decompiler"}
        want = {entry.split("\n")[0] for entry in listed}
        problems += [f"{name}: not in {options.check}" for name in sorted(want - have)]
        problems += [f"{name}: in {options.check} but no longer used" for name in sorted(have - want)]
        if problems:
            print("\n".join(problems), "\nWrite the file again; the top of this script says how.", file=sys.stderr)
            return 1
        print(f"{options.check}: all {len(want)} components are listed")
        return 0
    commit = subprocess.run(["git", "-C", str(options.ghidra), "rev-parse", "HEAD"],
                            check=True, capture_output=True, text=True).stdout.strip()
    add("Ghidra decompiler", "Apache-2.0",
        f"https://github.com/NationalSecurityAgency/ghidra/tree/{commit}",
        [options.ghidra / "LICENSE", options.ghidra / "NOTICE"])

    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"The source of {'ELFTrace' if options.android else 'elftrace-mcp'} is under the MIT license (LICENSE). This build contains the following")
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
