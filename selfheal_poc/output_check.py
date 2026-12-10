"""Standalone verifier for a candidate's ``out.duckdb``.

Runs in its own Python process and never imports candidate code. It reads a
JSON request from stdin and writes a JSON list of check records to stdout:

    {"workdir": "...", "expected": [["2026-12-01", 15.0], ...]}

The database is untrusted. The connection disables external access and
extension loading, and ``daily`` must be a ``BASE TABLE`` (a VIEW is rejected
before it is evaluated). All totals must be finite before comparison.
"""

from __future__ import annotations

import json
import math
import os
import sys

import duckdb

_CONNECT_CONFIG: dict[str, str | bool | int | float | list[str]] = {
    "enable_external_access": "false",
    "allow_unsigned_extensions": "false",
    "autoinstall_known_extensions": "false",
    "autoload_known_extensions": "false",
}
_NUMERIC_TYPES = (
    "DOUBLE",
    "DECIMAL",
    "FLOAT",
    "REAL",
    "BIGINT",
    "INTEGER",
    "HUGEINT",
    "UBIGINT",
    "UINTEGER",
)


def _check(name: str, status: str, detail: str = "", observed: str = "", expected: str = "") -> dict:
    return {
        "name": name,
        "status": status,
        "detail": detail,
        "observed": observed,
        "expected": expected,
    }


def _emit(checks: list[dict]) -> int:
    print(json.dumps(checks))
    return 0


def main() -> int:
    try:
        request = json.load(sys.stdin)
        workdir = str(request["workdir"])
        expected = [(str(day), float(total)) for day, total in request["expected"]]
    except Exception as exc:  # noqa: BLE001 - a bad request is a failed check
        return _emit([_check("output check", "fail", f"bad request: {type(exc).__name__}: {exc}")])

    db = os.path.join(workdir, "out.duckdb")
    if not os.path.isfile(db):
        return _emit([_check("output table daily", "fail", "out.duckdb was not written")])

    try:
        con = duckdb.connect(db, read_only=True, config=_CONNECT_CONFIG)
    except Exception as exc:  # noqa: BLE001 - a corrupt database is a failed check
        return _emit([_check("output table daily", "fail", f"cannot open out.duckdb: {type(exc).__name__}")])

    try:
        rows = con.execute(
            "SELECT table_name, table_type FROM information_schema.tables "
            "WHERE table_name = 'daily' LIMIT 2"
        ).fetchall()
        if not rows:
            return _emit([_check("output table daily", "fail", "daily is missing")])
        if len(rows) != 1 or str(rows[0][1]).upper() != "BASE TABLE":
            return _emit([_check("output table daily", "fail", f"daily must be a BASE TABLE, got {rows}")])

        described = con.execute("DESCRIBE daily").fetchmany(128)
        if len(described) >= 128:
            return _emit([_check("daily schema", "fail", "too many columns")])
        columns = [row[0] for row in described]
        types = {row[0]: str(row[1]).upper() for row in described}
        if columns != ["order_date", "total"]:
            return _emit(
                [
                    _check(
                        "daily schema",
                        "fail",
                        f"columns={columns}",
                        observed=str(columns),
                        expected="['order_date', 'total']",
                    )
                ]
            )
        if not any(token in types.get("total", "") for token in _NUMERIC_TYPES):
            return _emit([_check("daily schema", "fail", f"total type={types.get('total')}")])
        if not any(token in types.get("order_date", "") for token in ("DATE", "TIMESTAMP")):
            return _emit([_check("daily schema", "fail", f"order_date type={types.get('order_date')}")])
        actual = con.execute("SELECT order_date, total FROM daily ORDER BY 1 LIMIT 1001").fetchall()
        if len(actual) > 1000:
            return _emit([_check("row count", "fail", "too many rows")])
    except Exception as exc:  # noqa: BLE001 - query failure is a failed check, not a crash
        return _emit([_check("output table daily", "fail", f"query failed: {type(exc).__name__}: {str(exc)[:300]}")])
    finally:
        con.close()

    checks = [_check("daily schema", "pass", "order_date, total")]
    if len(actual) != len(expected):
        checks.append(
            _check(
                "row count",
                "fail",
                f"{len(actual)} != {len(expected)}",
                observed=str(len(actual)),
                expected=str(len(expected)),
            )
        )
    else:
        checks.append(_check("row count", "pass", f"{len(actual)} rows"))

    mismatches: list[str] = []
    for (actual_day, actual_total), (expected_day, expected_total) in zip(actual, expected):
        try:
            value = float(actual_total)
        except (TypeError, ValueError):
            mismatches.append(f"{actual_day}: {actual_total!r} is not numeric")
            continue
        if not math.isfinite(value) or not math.isfinite(expected_total):
            mismatches.append(f"{actual_day}: non-finite total ({actual_total!r})")
            continue
        if value < 0 or expected_total < 0:
            mismatches.append(f"{actual_day}: negative total ({actual_total!r})")
            continue
        if str(actual_day) != expected_day or not math.isclose(
            value, expected_total, rel_tol=0.0, abs_tol=1e-9
        ):
            mismatches.append(f"{actual_day}: {actual_total} != {expected_total}")

    if mismatches:
        checks.append(
            _check(
                "totals reconcile",
                "fail",
                "; ".join(mismatches[:3]),
                observed=f"{len(mismatches)} mismatched rows",
                expected="finite exact totals from the input snapshot",
            )
        )
    else:
        checks.append(_check("totals reconcile", "pass", f"{len(expected)} rows match"))

    return _emit(checks)


if __name__ == "__main__":
    raise SystemExit(main())
