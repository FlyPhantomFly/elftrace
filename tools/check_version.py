#!/usr/bin/env python3
"""Check that every place that names the ELFTrace version agrees.

    python3 tools/check_version.py              # source tree
    python3 tools/check_version.py --tag v3.4.0 # a release tag as well

Compares `elftrace-core/Cargo.toml` `version`, `app/build.gradle.kts`
`appVersion`, and the first versioned `## x.y.z` section of `CHANGELOG.md`
(an `## Unreleased` section above it is allowed, except for a tag). With
`--tag`, the tag must be `v<version>` and the top changelog section must be
that version, since the release job publishes it as the release notes.
The versionCode is derived from the version in Gradle
(major*1000 + minor*100 + patch); the check rejects a version that scheme
cannot encode. Exits 1 with one line per problem.
"""

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def cargo_version() -> str:
    text = (ROOT / "elftrace-core" / "Cargo.toml").read_text()
    package = text.split("[package]", 1)[1].split("\n[", 1)[0]
    match = re.search(r'^version\s*=\s*"([^"]+)"', package, re.M)
    if not match:
        raise SystemExit("Cargo.toml: no [package] version")
    return match.group(1)


def gradle_version() -> str:
    text = (ROOT / "app" / "build.gradle.kts").read_text()
    match = re.search(r'^val appVersion\s*=\s*"([^"]+)"', text, re.M)
    if not match:
        raise SystemExit('app/build.gradle.kts: no `val appVersion = "x.y.z"`')
    return match.group(1)


def changelog_sections() -> list:
    text = (ROOT / "CHANGELOG.md").read_text()
    return [line[3:].strip() for line in text.splitlines() if line.startswith("## ")]


def version_code(version: str):
    match = VERSION.match(version)
    if not match:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    if minor > 9 or patch > 99:
        return None
    return major * 1000 + minor * 100 + patch


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", help="release tag to check, e.g. v3.3.0")
    args = parser.parse_args()

    problems = []
    cargo = cargo_version()
    gradle = gradle_version()
    if cargo != gradle:
        problems.append(f"Cargo.toml says {cargo} but app/build.gradle.kts says {gradle}")
    code = version_code(gradle)
    if code is None:
        problems.append(
            f"{gradle} cannot be encoded as major*1000 + minor*100 + patch "
            "(minor 0-9, patch 0-99); change the scheme in app/build.gradle.kts first"
        )
    elif code < 3100:
        problems.append(f"versionCode {code} is below 3.1.0's 3100 and would not install as an update")

    sections = changelog_sections()
    versioned = [section for section in sections if VERSION.match(section)]
    if not versioned:
        problems.append("CHANGELOG.md has no `## x.y.z` section")
    elif versioned[0] != cargo:
        unreleased = sections and sections[0].lower() == "unreleased"
        # Between releases the top versioned section is the last release and
        # the version files already name it; only a mismatch is an error.
        problems.append(
            f"the newest CHANGELOG.md section is {versioned[0]} but the version is {cargo}"
            + (" (move the Unreleased items into a section for it)" if unreleased else "")
        )

    if args.tag:
        expected = f"v{cargo}"
        if args.tag != expected:
            problems.append(f"tag {args.tag} does not match the version (expected {expected})")
        if sections and sections[0] != cargo:
            problems.append(
                f"the top CHANGELOG.md section is '{sections[0]}', but a release of "
                f"{cargo} publishes the '## {cargo}' section as its notes"
            )

    for problem in problems:
        print(f"version check: {problem}", file=sys.stderr)
    if not problems:
        print(f"version check: {cargo} (versionCode {code}) agrees everywhere"
              + (f", tag {args.tag}" if args.tag else ""))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
