"""Writes a shields.io endpoint file for the README's badges.

    python3 .github/badges.py tests LABEL CTEST_LOG OUT_FILE
    python3 .github/badges.py coverage LABEL REPORT OUT_FILE

tests: LABEL (e.g. "linux tests") and the passed and failed counts from
ctest's output. coverage: LABEL (e.g. "linux coverage") and the line
coverage from REPORT, either `llvm-cov export -summary-only` (.json, the
Linux job) or a Cobertura file (.xml, OpenCppCoverage in the Windows job),
with the same color thresholds for both. Prints a Markdown line for the job
summary.
"""

import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET


def tests(label, log_path):
    log = pathlib.Path(log_path).read_text(errors="replace") if pathlib.Path(log_path).exists() else ""
    # "100% tests passed out of 914" or "99% tests passed, 2 tests failed out of 914".
    m = re.search(r"\d+% tests passed(?:, (\d+) tests? failed)? out of (\d+)", log)
    if not m:
        return label, "no result", "lightgrey"
    failed, total = int(m.group(1) or 0), int(m.group(2))
    skipped = len(re.findall(r"^\s*\d+ - .* \((?:Skipped|Disabled)\)\s*$", log, re.M))
    passed = total - failed - skipped
    message = f"{passed} passed" + (f", {failed} failed" if failed else "")
    return label, message, "red" if failed else "brightgreen"


def cobertura_percent(report):
    """Line coverage over the distinct (file, line) pairs: a file compiled into
    several modules (one Cobertura package each) counts once, a line as
    covered when any module ran it."""
    lines = {}
    for cls in ET.parse(report).iter("class"):
        name = cls.get("filename", "").replace("\\", "/").lower()
        for line in cls.iter("line"):
            key = (name, line.get("number"))
            lines[key] = lines.get(key, False) or int(line.get("hits", "0")) > 0
    if not lines:
        return None
    return 100.0 * sum(lines.values()) / len(lines)


def coverage(label, report_path):
    report = pathlib.Path(report_path)
    if not report.exists():
        return label, "unknown", "lightgrey"
    if report.suffix == ".xml":
        percent = cobertura_percent(report)
        if percent is None:
            return label, "unknown", "lightgrey"
    else:
        percent = json.loads(report.read_text())["data"][0]["totals"]["lines"]["percent"]
    color = next(c for limit, c in [(90, "brightgreen"), (80, "green"), (70, "yellowgreen"), (60, "yellow"),
                                    (50, "orange"), (0, "red")] if percent >= limit)
    return label, f"{percent:.1f}%", color


kind, args = sys.argv[1], sys.argv[2:]
if kind == "tests":
    label, message, color = tests(args[0], args[1])
    out = args[2]
elif kind == "coverage":
    label, message, color = coverage(args[0], args[1])
    out = args[2]
else:
    sys.exit(f"unknown badge kind {kind!r}")
path = pathlib.Path(out)
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps({"schemaVersion": 1, "label": label, "message": message, "color": color}) + "\n")
print(f"{label}: {message}\n")
