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
import os
import resource
import subprocess
import sys

import duckdb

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
        p = subprocess.run(
            sandbox().wrap([sys.executable, "-I", "pipeline.py"]),
            cwd=workdir,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            preexec_fn=_limits,
        )
        out = (p.stdout or "") + (p.stderr or "")
        _write_log(workdir, out)
        return p.returncode, out[-2000:]
    except subprocess.TimeoutExpired:
        _write_log(workdir, "verify timed out after 30s")
        return 124, "verify timed out after 30s"


def _write_log(workdir: str, text: str) -> None:
    with open(os.path.join(workdir, "stdout.txt"), "w", encoding="utf-8") as handle:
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


_NUMERIC_TOTAL_TYPES = ("DOUBLE", "DECIMAL", "FLOAT", "REAL", "BIGINT", "INTEGER", "HUGEINT")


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
    """Independent business checks over the candidate's ``out.duckdb``.

    This runs in the verifier process, after the candidate exits. It never
    imports or executes candidate code; it only reads the database and the
    input constant.
    """
    db = os.path.join(workdir, "out.duckdb")
    if not os.path.exists(db):
        return [CheckResult("output table daily", "fail", "out.duckdb was not written")]

    try:
        con = duckdb.connect(db, read_only=True)
    except Exception as exc:  # noqa: BLE001 - a corrupt database is a failed check
        return [CheckResult("output table daily", "fail", f"cannot open out.duckdb: {type(exc).__name__}: {exc}")]

    try:
        tables = {row[0] for row in con.execute("SELECT table_name FROM information_schema.tables").fetchall()}
        if "daily" not in tables:
            return [CheckResult("output table daily", "fail", f"tables={sorted(tables)}")]

        described = con.execute("DESCRIBE daily").fetchall()
        columns = [row[0] for row in described]
        types = {row[0]: str(row[1]).upper() for row in described}
        if columns != ["order_date", "total"]:
            return [
                CheckResult(
                    "daily schema",
                    "fail",
                    f"columns={columns}",
                    observed=str(columns),
                    expected="['order_date', 'total']",
                )
            ]
        if not any(token in types.get("total", "") for token in _NUMERIC_TOTAL_TYPES):
            return [CheckResult("daily schema", "fail", f"total type={types.get('total')}")]
        if not any(token in types.get("order_date", "") for token in ("DATE", "TIMESTAMP")):
            return [CheckResult("daily schema", "fail", f"order_date type={types.get('order_date')}")]
        actual = con.execute("SELECT order_date, total FROM daily ORDER BY 1").fetchall()
    finally:
        con.close()

    expected = expected_daily()
    checks = [CheckResult("daily schema", "pass", "order_date, total")]

    if len(actual) != len(expected):
        checks.append(
            CheckResult(
                "row count",
                "fail",
                f"{len(actual)} != {len(expected)}",
                observed=str(len(actual)),
                expected=str(len(expected)),
            )
        )
    else:
        checks.append(CheckResult("row count", "pass", f"{len(actual)} rows"))

    mismatches: list[str] = []
    for (actual_day, actual_total), (expected_day, expected_total) in zip(actual, expected):
        try:
            actual_value = float(actual_total)
        except (TypeError, ValueError):
            mismatches.append(f"{actual_day}: {actual_total!r} is not numeric")
            continue
        if str(actual_day) != expected_day or abs(actual_value - expected_total) > 1e-9:
            mismatches.append(f"{actual_day}: {actual_total} != {expected_total}")

    if mismatches:
        checks.append(
            CheckResult(
                "totals reconcile",
                "fail",
                "; ".join(mismatches[:3]),
                observed=f"{len(mismatches)} mismatched rows",
                expected="exact totals from orders.csv",
            )
        )
    else:
        checks.append(CheckResult("totals reconcile", "pass", f"{len(expected)} rows match"))

    return checks