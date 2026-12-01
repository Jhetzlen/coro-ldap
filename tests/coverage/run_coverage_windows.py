"""OpenCppCoverage line coverage on src and include, for an MSVC build on
Windows (docs/DEVELOPMENT.md "Coverage"):

    python tests/coverage/run_coverage_windows.py BUILD_DIR

BUILD_DIR is an existing, built Debug build (static libraries: the test
executables' PDBs then hold the library code). The test executables are the
ones ctest lists without the "integration" label; each runs once, all its
test cases in one process (ctest's process per test case would load the
PDBs hundreds of times), with its child processes (jhetz-ldapsearch). The
DLLs the tests need (ICU, OpenSSL) must be on PATH, as for ctest.

Writes BUILD_DIR/opencppcoverage/: one binary .cov per executable, merged
into cobertura.xml (read by .github/badges.py) and html/index.html. Exits
with the first failing executable's status; the report covers every run.
OPENCPPCOVERAGE names the tool if it is not on PATH or in Program Files.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys


def find_tool():
    for candidate in (os.environ.get("OPENCPPCOVERAGE"), shutil.which("OpenCppCoverage"),
                      os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "OpenCppCoverage",
                                   "OpenCppCoverage.exe")):
        if candidate and pathlib.Path(candidate).is_file():
            return candidate
    sys.exit("error: OpenCppCoverage not found (choco install opencppcoverage, or set OPENCPPCOVERAGE)")


def test_executables(build):
    """The distinct executables of the non-integration ctest tests that were
    built in BUILD_DIR, each with its working directory."""
    listing = subprocess.run(["ctest", "--test-dir", str(build), "--show-only=json-v1", "-LE", "integration"],
                             check=True, capture_output=True, text=True).stdout
    found = {}
    for test in json.loads(listing).get("tests", []):
        command = test.get("command") or []
        if not command:
            continue
        exe = pathlib.Path(command[0]).resolve()
        if build not in exe.parents or exe in found:
            continue
        cwd = next((p["value"] for p in test.get("properties", []) if p.get("name") == "WORKING_DIRECTORY"),
                   str(exe.parent))
        found[exe] = os.path.normpath(cwd)
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = pathlib.Path(__file__).resolve().parents[2]
    build = pathlib.Path(sys.argv[1]).resolve()
    out = build / "opencppcoverage"
    tool = find_tool()
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)

    # Only our sources, and only the modules built here (not ICU's and
    # OpenSSL's DLLs, whose PDBs would only cost time).
    filters = ["--sources", f"{root / 'src'}{os.sep}", "--sources", f"{root / 'include'}{os.sep}",
               "--modules", f"{build}{os.sep}"]
    executables = test_executables(build)
    if not executables:
        sys.exit(f"error: ctest lists no test executables in {build}")

    status = 0
    reports = []
    for exe, cwd in sorted(executables.items()):
        report = out / f"{exe.stem}.cov"
        print(f"== {exe.name}", flush=True)
        rc = subprocess.run([tool, "--quiet", "--cover_children", *filters, "--working_dir", cwd,
                             "--export_type", f"binary:{report}", "--", str(exe)]).returncode
        if rc != 0:
            print(f"warning: {exe.name} exited with {rc}", file=sys.stderr)
            status = status or rc
        if report.exists():
            reports.append(report)
    if not reports:
        sys.exit("error: no coverage recorded")

    print("== report", flush=True)
    inputs = [arg for report in reports for arg in ("--input_coverage", str(report))]
    subprocess.run([tool, "--quiet", *inputs, "--export_type", f"cobertura:{out / 'cobertura.xml'}",
                    "--export_type", f"html:{out / 'html'}"], check=True)
    print(f"Cobertura report: {out / 'cobertura.xml'}\nHTML report: {out / 'html' / 'index.html'}")
    return status


if __name__ == "__main__":
    sys.exit(main())
