#!/usr/bin/env python3
"""Run the ldap demo's headless end-to-end test.

Starts the local LDAP fixture, hands its connection details to the 4D side via
demo-test-input.json, runs tool4d with the demo test startup method and reports
the result of every case.

    $ python3 tools/run_smoke.py
    $ python3 tools/run_smoke.py --tool4d /path/to/tool4d

Exit code 0 means every case passed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PROJECT = REPO / "Project" / "ldap-demo.4DProject"
FIXTURE = REPO / "tools" / "ldap-fixture" / "ldap_fixture.py"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import resolve_dependency  # noqa: E402  (needs the path above)

INPUT = REPO / "demo-test-input.json"
REPORT = REPO / "demo-test-report.json"

DEFAULT_TOOL4D = Path(
    "/Applications/4D 21.2 LTS (100694)/tool4d.app/Contents/MacOS/tool4d"
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool4d", default=os.environ.get("TOOL4D_PATH", ""))
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--keep-files", action="store_true")
    return parser.parse_args()


def tool4d_binary(argument: str) -> Path:
    candidate = Path(argument) if argument else DEFAULT_TOOL4D
    if not candidate.exists():
        sys.exit(f"tool4d not found: {candidate}\nPass --tool4d or set TOOL4D_PATH")
    return candidate


def start_fixture() -> dict:
    """Stop any stale fixture, start a fresh one, return its status."""
    subprocess.run(
        [sys.executable, str(FIXTURE), "--stop"],
        capture_output=True,
    )
    # Remove any status file left by a previous run: reading a stale one here
    # would race with the fresh fixture overwriting it a moment later.
    INPUT.unlink(missing_ok=True)
    process = subprocess.Popen(
        [sys.executable, str(FIXTURE), "--status", str(INPUT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if INPUT.exists():
            try:
                status = json.loads(INPUT.read_text(encoding="utf-8"))
                if process.poll() is None:
                    return status
            except json.JSONDecodeError:
                pass
        if process.poll() is not None:
            break
        time.sleep(0.2)
    stderr = process.stderr.read() if process.stderr else ""
    process.terminate()
    sys.exit(f"the LDAP fixture did not start:\n{stderr}")


def main() -> int:
    args = parse_args()
    binary = tool4d_binary(args.tool4d)

    # A fresh clone has no resolved component yet: tool4d only reads what the
    # Dependency manager already put in .local-components.
    if not resolve_dependency.ensure(REPO):
        print("the ldap dependency could not be resolved", file=sys.stderr)
        return 1

    if REPORT.exists():
        REPORT.unlink()

    status = start_fixture()
    print(
        f"fixture: {status['uriLdaps']} and {status['uriStartTls']}"
        f" ({status['entries']} entries)"
    )

    # The component's caCert option takes PEM text (or base64 DER), not a path.
    ca_cert = Path(status["caCert"]).read_text(encoding="utf-8")
    input_data = {
        "uri": status["uriLdaps"],
        "uriStartTls": status["uriStartTls"],
        "base": status["base"],
        "bindDN": status["bindDN"],
        "password": status["password"],
        "caCert": ca_cert,
    }
    INPUT.write_text(json.dumps(input_data, indent=1), encoding="utf-8")

    # tool4d needs a writable "Application Support/tool4d/<project name>" folder.
    # FIXED_USER_HOME makes that independent of the machine's real home folder.
    home = Path(tempfile.mkdtemp(prefix="ldap-demo-t4d-"))
    (home / "Library" / "Application Support").mkdir(parents=True, exist_ok=True)

    environment = dict(os.environ)
    environment["CFFIXED_USER_HOME"] = str(home)

    command = [
        str(binary),
        "--dataless",
        "--skip-onstartup",
        "--startup-method=LdapDemoTest",
        f"--project={PROJECT}",
    ]
    print("running:", " ".join(command))
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            env=environment,
            timeout=args.timeout,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        output = completed.stdout
        exit_code = completed.returncode
    except subprocess.TimeoutExpired as timeout:
        output = timeout.stdout or ""
        exit_code = -1
    finally:
        subprocess.run(
            [sys.executable, str(FIXTURE), "--stop"], capture_output=True
        )
        shutil.rmtree(home, ignore_errors=True)

    elapsed = time.monotonic() - started
    report = {}
    if REPORT.exists():
        try:
            report = json.loads(REPORT.read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            print(f"unreadable report: {error}")

    print()
    if report:
        print(
            f"finished={report.get('finished')} success={report.get('success')}"
            f" phase={report.get('phase')}"
        )
        for case in report.get("cases", []):
            mark = "PASS" if case.get("ok") else "FAIL"
            print(f"  {mark}  {case.get('name')}")
            if not case.get("ok"):
                print(f"        {case.get('detail')}")
    else:
        print("no report was written")

    success = bool(report.get("success")) and bool(report.get("finished"))
    print()
    print(f"{'PASS' if success else 'FAIL'} in {elapsed:.1f}s (tool4d exit code {exit_code})")

    if not success and output.strip():
        print("--- tool4d output -------------------------------------------")
        print(output.strip()[-4000:])

    if success and not args.keep_files and INPUT.exists():
        INPUT.unlink()
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
