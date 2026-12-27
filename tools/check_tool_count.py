#!/usr/bin/env python3
"""Check that every place that states or lists the MCP tools agrees with the code.

    python3 tools/check_tool_count.py           # source tree
    python3 tools/check_tool_count.py --github  # the GitHub description as well

Reads the tool names from `tool_definitions()` in `elftrace-core/src/mcp.rs`
and compares them with the number in `README.md`, `docs/README.md` and
`docs/MCP_TOOLS.md`, with the rows of the tables in `docs/MCP_TOOLS.md` and,
with `--github`, with a number in the description of the repository. That one
shows what is released, so check it after a release. Changes nothing. Exits 1
with one line per problem.
"""

import argparse
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATED = {
    "README.md": r"\*\*MCP server\*\* — (\d+) tools",
    "docs/README.md": r"All (\d+) tools an assistant can call",
    "docs/MCP_TOOLS.md": r"The (\d+) tools ELFTrace",
}


def tool_names() -> list:
    text = (ROOT / "elftrace-core" / "src" / "mcp.rs").read_text()
    body = text.split("fn tool_definitions() -> Value {", 1)[1].split("\n}\n", 1)[0]
    names = re.findall(r'^            "name": "([a-z0-9_]+)"', body, re.M)
    if not names:
        raise SystemExit("elftrace-core/src/mcp.rs: no tools found in tool_definitions()")
    return names


def description() -> str:
    request = urllib.request.Request(
        "https://api.github.com/repos/FlyPhantomFly/elftrace", headers={"User-Agent": "check-tool-count"}
    )
    with urllib.request.urlopen(request, timeout=20) as reply:
        return json.load(reply)["description"] or ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--github", action="store_true", help="also check the GitHub description")
    args = parser.parse_args()

    names = tool_names()
    problems = []
    for path, pattern in STATED.items():
        stated = re.findall(pattern, (ROOT / path).read_text())
        if not stated:
            problems.append(f"{path} no longer says /{pattern}/; update STATED in this script")
        problems += [f"{path} says {n} tools but there are {len(names)}" for n in stated if int(n) != len(names)]

    rows = re.findall(r"^\| `([a-z0-9_]+)`", (ROOT / "docs" / "MCP_TOOLS.md").read_text(), re.M)
    problems += [f"docs/MCP_TOOLS.md has no row for {name}" for name in sorted(set(names) - set(rows))]
    problems += [f"docs/MCP_TOOLS.md has a row for {name}, which is no tool" for name in sorted(set(rows) - set(names))]

    if args.github:
        text = description()
        problems += [
            f"the GitHub description says {n} tools but there are {len(names)}: {text}"
            for n in re.findall(r"\b(\d+)\s+(?:\w+ )?tools\b", text)
            if int(n) != len(names)
        ]

    for problem in problems:
        print(f"tool count check: {problem}", file=sys.stderr)
    if not problems:
        print(f"tool count check: {len(names)} tools, stated and listed everywhere")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
