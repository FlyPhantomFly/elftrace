#!/usr/bin/env python3
"""Compare our Hermes tables with the compilers Meta has released.

hermes-decomp carries one table of opcodes and one of builtins per bytecode
version. A version it lacks cannot be opened, and a wrong table is worse: the
code reads well and is false. For each release line on npm (the dist-tags of
`hermes-compiler`) this reads the sources of the released version and checks
the tables at the hermes-decomp revision that elftrace-core/Cargo.toml pins.

Needs the network; standard library only. Run by .github/workflows/fuzz.yml.
"""

import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = "https://raw.githubusercontent.com"
DIST_TAGS = "https://registry.npmjs.org/-/package/hermes-compiler/dist-tags"
LINES = ("latest", "latest-v1", "latest-v0")


def fetch(url):
    """The text at `url`, or None when there is no such file."""
    try:
        with urllib.request.urlopen(url, timeout=60) as reply:
            return reply.read().decode()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def opcodes(text):
    """(name, operand types) of each opcode in a BytecodeList.def, in order."""
    out = []
    pattern = r"^DEFINE_(OPCODE|JUMP)_(\d)\(([^)]*)\)"
    for kind, count, arguments in re.findall(pattern, text, re.M):
        name, *types = [part.strip() for part in arguments.split(",")]
        if kind == "OPCODE":
            out.append((name, types))
        else:
            registers = ["Reg8"] * (int(count) - 1)
            out.append((name, ["Addr8", *registers]))
            out.append((name + "Long", ["Addr32", *registers]))
    return out


def builtins(text):
    """The method names of a Builtins.def, in order."""
    pattern = r"^(?:NORMAL_METHOD|BUILTIN_METHOD|PRIVATE_BUILTIN|JS_BUILTIN)\(([^)]*)\)"
    return [found.split(",")[-1].strip() for found in re.findall(pattern, text, re.M)]


def first_difference(theirs, ours):
    for index in range(max(len(theirs), len(ours))):
        pair = [side[index] if index < len(side) else None for side in (theirs, ours)]
        if pair[0] != pair[1]:
            return f"number {index} is {pair[0]} in Hermes and {pair[1]} in our table"
    return None


def pinned():
    cargo = (ROOT / "elftrace-core" / "Cargo.toml").read_text()
    found = re.search(r'hbc-decomp = \{ git = "https://github.com/([^"]+?)(?:\.git)?", rev = "(\w+)"', cargo)
    if not found:
        sys.exit("cannot find the hbc-decomp revision in Cargo.toml")
    crate = f"{RAW}/{found[1]}/{found[2]}/crates/hbc-decomp"
    if fetch(f"{crate}/Cargo.toml") is None:
        sys.exit(f"hermes-decomp {found[2][:7]} is not on GitHub ({found[1]})")
    return f"{crate}/resources"


def check(release, tables):
    """The problems with one released compiler version, and its bytecode version."""
    for tag in (f"hermes-v{release}", f"v{release}"):
        base = f"{RAW}/facebook/hermes/{tag}/include/hermes"
        header = fetch(f"{base}/BCGen/HBC/BytecodeVersion.h")
        if header:
            break
    else:
        return None, [f"no source tag for {release}"]
    version = int(re.search(r"BYTECODE_VERSION = (\d+)", header)[1])
    table = fetch(f"{tables}/bytecode/Bytecode{version}.json")
    if table is None:
        return version, ["hermes-decomp has no table for it"]
    # A trailing S marks a string id; BytecodeList.def says that elsewhere.
    ours = [
        (row["Name"], [kind.removesuffix("S") for kind in row["OperandTypes"]])
        for row in json.loads(table)["Definitions"]
    ]
    problems = []
    difference = first_difference(opcodes(fetch(f"{base}/BCGen/HBC/BytecodeList.def")), ours)
    if difference:
        problems.append(f"opcode {difference}")
    names = fetch(f"{tables}/builtins/Builtins{version}.json")
    ours = [name.split(".")[-1] for name in json.loads(names or "[]")]
    difference = first_difference(builtins(fetch(f"{base}/FrontEndDefs/Builtins.def")), ours)
    if difference:
        problems.append(f"builtin {difference}")
    return version, problems


def main():
    tables = pinned()
    releases = json.loads(fetch(DIST_TAGS))
    failed = False
    for line in LINES:
        if line not in releases:
            continue
        version, problems = check(releases[line], tables)
        print(f"{line}: hermes-compiler {releases[line]}, bytecode v{version}: "
              f"{'; '.join(problems) or 'ok'}")
        failed |= bool(problems)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
