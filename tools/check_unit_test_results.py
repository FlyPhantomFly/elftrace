#!/usr/bin/env python3
"""Report the JVM unit-test results, and fail unless they prove a green run.

The XML that Gradle leaves in app/build is only evidence while it is current,
so this check refuses three things a plain scan would wave through:

* no reports at all, or reports holding zero test cases;
* any <failure> or <error>, counted by element presence (a <failure> that holds
  only text is falsy in ElementTree, so `find('failure') or find('error')`
  silently drops every real failure);
* a report older than the newest source or build file, which means the
  numbers describe code that is no longer here.

Usage: tools/check_unit_test_results.py [--results DIR] [--sources DIR ...]
Exit status is 0 only when the reports are current and every test passed.
"""
import argparse
import glob
import os
import sys
import xml.etree.ElementTree as ET

DEFAULT_RESULTS = "app/build/test-results/testDebugUnitTest"
DEFAULT_SOURCES = ["app/src/main/java", "app/src/test", "app/build.gradle.kts", "gradle.properties"]


def newest_source_mtime(sources):
    newest = 0.0
    for source in sources:
        if os.path.isfile(source):
            newest = max(newest, os.path.getmtime(source))
            continue
        for path in glob.glob(os.path.join(source, "**", "*"), recursive=True):
            if os.path.isfile(path):
                newest = max(newest, os.path.getmtime(path))
    return newest


def read_report(path):
    root = ET.parse(path).getroot()
    failures = []
    for case in root.iter("testcase"):
        bad = case.find("failure")
        if bad is None:
            bad = case.find("error")
        if bad is None:
            continue
        where = ".".join(filter(None, [case.get("classname"), case.get("name")]))
        message = (bad.get("message") or bad.get("type") or "").strip()
        failures.append((where, message.splitlines()[0][:200] if message else ""))
    return int(root.get("tests") or 0), failures


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results", default=DEFAULT_RESULTS)
    parser.add_argument("--sources", nargs="+", default=DEFAULT_SOURCES)
    args = parser.parse_args()

    reports = sorted(glob.glob(os.path.join(args.results, "*.xml")))
    if not reports:
        print(f"FAIL: no JUnit reports under {args.results}; run ./gradlew :app:testDebugUnitTest")
        return 1

    run_started = min(os.path.getmtime(path) for path in reports)
    newest_source = newest_source_mtime(args.sources)
    if newest_source > run_started:
        print(
            "FAIL: the reports are older than the newest source; rerun "
            "./gradlew :app:testDebugUnitTest before trusting them"
        )
        return 1

    total = 0
    failures = []
    for path in reports:
        tests, bad = read_report(path)
        total += tests
        failures.extend(bad)

    if total == 0:
        print(f"FAIL: {len(reports)} report(s) hold zero test cases; the suite did not run")
        return 1

    if failures:
        grouped = {}
        for where, message in failures:
            grouped.setdefault(message, []).append(where)
        print(f"{len(failures)} of {total} tests failed")
        for message, cases in sorted(grouped.items(), key=lambda item: -len(item[1])):
            print(f"  {len(cases)} x {message or '(no message)'}")
            for where in cases[:5]:
                print(f"      {where}")
        return 1

    print(f"{total} tests passed in {len(reports)} suites")
    return 0


if __name__ == "__main__":
    sys.exit(main())
