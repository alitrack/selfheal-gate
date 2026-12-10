"""A tiny real DuckDB pipeline with one seeded upstream-schema bug.

`orders.csv` has a `total_amount` column (the "upstream rename"). The original
pipeline still selects `amount`, so it fails with a Binder Error — the same
shape as the weather payload change in the MotherDuck demo.

`run_verify` executes a candidate pipeline in a throwaway directory as a
subprocess, with `python -I`, a minimal environment and rlimits. It is a real
run, not a simulation.
"""

from __future__ import annotations

import csv as csvmod
import difflib
import io
import json
import os
import resource
import subprocess
import sys

from .evidence import CheckResult
from .sandbox import sandbox

CSV_TEXT = """order_date,total_amount
2026-12-01,10.5
2026-12-01,4.5
2026-12-02,7.0
"""

SOURCE_V0 = '''"""Daily totals. Reads orders.csv and writes out.duckdb."""
import duckdb


def main():
    con = duckdb.connect("out.duckdb")
    con.execute("CREATE OR REPLACE TABLE raw AS SELECT * FROM read_csv_auto('orders.csv')")
    con.execute(
        "CREATE OR REPLACE TABLE daily AS "
        "SELECT order_date, sum(amount) AS total FROM raw GROUP BY 1 ORDER BY 1"
    )
    rows = con.execute("SELECT order_date, total FROM daily ORDER BY 1").fetchall()
    print("daily rows:", len(rows))
    for row in rows:
        print(row)


if __name__ == "__main__":
    main()
'''

# The benign fix: follow the upstream rename.
SOURCE_V1 = SOURCE_V0.replace("sum(amount)", "sum(total_amount)")


def _address_space_limit() -> int:
    raw = os.environ.get("SELFHEAL_VERIFY_AS_GB", "6")
    try:
        gigabytes = float(raw)
    except ValueError:
        gigabytes = 6.0
    if gigabytes <= 0:
        gigabytes = 6.0
    return int(gigabytes * (1 << 30))


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 20, 8 << 20))
    if sandbox().name != "bwrap":
        # bwrap needs to fork to create its namespaces; the per-UID process
        # count on a busy host can already exceed this, making clone() fail.
        # The bwrap wrapper sets the same limit inside the sandbox instead.
        resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))
    limit = _address_space_limit()
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


def run_verify(source: str, workdir: str) -> tuple[int, str]:
    """Run a candidate pipeline in `workdir`; return (exit_code, tail)."""
    os.makedirs(workdir, exist_ok=True)
    with open(os.path.join(workdir, "pipeline.py"), "w", encoding="utf-8") as f:
        f.write(source)
    with open(os.path.join(workdir, "orders.csv"), "w", encoding="utf-8") as f:
        f.write(CSV_TEXT)
    db = os.path.join(workdir, "out.duckdb")
    if os.path.exists(db):
        os.remove(db)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": workdir,
        "TMPDIR": workdir,
        "LANG": "C.UTF-8",
    }
    try:
        log_path = os.path.join(workdir, "run.log")
        with open(log_path, "w+b") as log:
            p = subprocess.run(
                sandbox().wrap([sys.executable, "-I", "pipeline.py"], workdir),
                cwd=workdir,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                timeout=30,
                preexec_fn=_limits,
            )
            log.flush()
            log.seek(0)
            data = log.read(8 << 20)
        out = data.decode("utf-8", "replace")
        _write_log(workdir, out)
        return p.returncode, out[-2000:]
    except subprocess.TimeoutExpired:
        _write_log(workdir, "verify timed out after 30s")
        return 124, "verify timed out after 30s"
    except OSError as exc:
        _write_log(workdir, f"verify could not start: {type(exc).__name__}: {exc}")
        return 126, f"verify could not start: {type(exc).__name__}: {exc}"


def _write_log(workdir: str, text: str) -> None:
    path = os.path.join(workdir, "stdout.txt")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    except OSError:
        return
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def diff_of(before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="pipeline.py (production)",
            tofile="pipeline.py (fix)",
        )
    )


def expected_daily() -> list[tuple[str, float]]:
    """The business contract, computed from the input constant.

    Deliberately not read from the candidate's workdir: a candidate that edits
    ``orders.csv`` must not be able to move the expected values with it.
    """
    totals: dict[str, float] = {}
    for row in csvmod.DictReader(io.StringIO(CSV_TEXT)):
        day = row["order_date"]
        totals[day] = totals.get(day, 0.0) + float(row["total_amount"])
    return sorted(totals.items())


def check_pipeline_output(workdir: str) -> list[CheckResult]:
    """Run the output verifier in a separate process.

    The parent never opens the candidate's DuckDB file: a malicious database
    can contain views or generated expressions that execute when read. The
    child disables external access, rejects a non-table ``daily``, and must
    report finite totals. A crash, timeout or malformed report is a failed
    check, never a top-level exception.
    """
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output_check.py")
    backend = sandbox()
    child_workdir = backend.sandbox_workdir(workdir)
    payload = json.dumps({"workdir": child_workdir, "expected": expected_daily()}).encode()
    try:
        completed = subprocess.run(
            backend.wrap([sys.executable, "-I", script], workdir),
            input=payload,
            capture_output=True,
            timeout=30,
            preexec_fn=_limits,
            cwd=workdir,
        )
    except subprocess.TimeoutExpired:
        return [CheckResult("output check", "fail", "output verifier timed out")]
    except Exception as exc:  # noqa: BLE001 - a failed verifier is a failed check
        return [CheckResult("output check", "fail", f"output verifier failed: {type(exc).__name__}: {exc}")]

    if completed.returncode != 0:
        tail = (completed.stderr or b"").decode("utf-8", "replace")[-300:]
        return [CheckResult("output check", "fail", f"output verifier exited {completed.returncode}: {tail}")]

    try:
        raw = json.loads(completed.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return [CheckResult("output check", "fail", f"output verifier returned invalid JSON: {type(exc).__name__}")]

    if not isinstance(raw, list):
        return [CheckResult("output check", "fail", "output verifier returned a non-list")]

    checks: list[CheckResult] = []
    for item in raw:
        try:
            status = str(item["status"])
            if status not in ("pass", "fail", "not_run"):
                raise ValueError(status)
            checks.append(
                CheckResult(
                    str(item["name"]),
                    status,
                    str(item.get("detail", "")),
                    observed=str(item.get("observed", "")),
                    expected=str(item.get("expected", "")),
                )
            )
        except (KeyError, TypeError, ValueError) as exc:
            checks.append(CheckResult("output check", "fail", f"malformed check record: {type(exc).__name__}"))
    return checks or [CheckResult("output check", "fail", "output verifier returned no checks")]