"""A tiny real DuckDB pipeline with one seeded upstream-schema bug.

`orders.csv` has a `total_amount` column (the "upstream rename"). The original
pipeline still selects `amount`, so it fails with a Binder Error — the same
shape as the weather payload change in the MotherDuck demo.

`run_verify` executes a candidate pipeline in a throwaway directory as a
subprocess, with `python -I`, a minimal environment and rlimits. It is a real
run, not a simulation.
"""

from __future__ import annotations

import difflib
import os
import resource
import subprocess
import sys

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


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))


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
            [sys.executable, "-I", "pipeline.py"],
            cwd=workdir,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            preexec_fn=_limits,
        )
        out = (p.stdout or "") + (p.stderr or "")
        return p.returncode, out[-2000:]
    except subprocess.TimeoutExpired:
        return 124, "verify timed out after 30s"


def diff_of(before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="pipeline.py (production)",
            tofile="pipeline.py (fix)",
        )
    )