"""Three-tier spend ledger, backed by DuckDB.

The source recipe enforces BUDGET_USD per incident and DAILY_BUDGET_USD per
UTC day *while the agent works* (healer_flight.py:77-78, 2399). This module
keeps the same shape and adds a per-action cap so a single gate call can be
bounded too.

Every check is fail-closed: if the ledger cannot be read, the caller must not
run the action. `Budget.check` raises `BudgetExceeded` instead of returning a
boolean so a forgotten check cannot silently pass.
"""

from __future__ import annotations

import datetime as dt
import threading
from dataclasses import dataclass

import duckdb


class BudgetExceeded(RuntimeError):
    """Raised before an action when its projected cost would cross a cap."""


@dataclass(frozen=True)
class Caps:
    per_action: float | None = None
    per_incident: float = 10.0
    per_day: float = 20.0


class Ledger:
    """Append-only spend log. Reads are sums, never stored copies."""

    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self.con = duckdb.connect(path)
        self.con.execute("SET TimeZone = 'UTC'")
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS spend (
                ts          TIMESTAMPTZ,
                incident_id VARCHAR,
                kind        VARCHAR,
                model       VARCHAR,
                usd         DOUBLE,
                detail      VARCHAR
            )
            """
        )

    def add(self, incident_id: str, kind: str, model: str, usd: float, detail: str = "") -> None:
        with self._lock:
            self.con.execute(
                "INSERT INTO spend VALUES (?, ?, ?, ?, ?, ?)",
                [dt.datetime.now(dt.timezone.utc), incident_id, kind, model, float(usd), detail],
            )

    def incident_total(self, incident_id: str) -> float:
        return float(
            self.con.execute(
                "SELECT coalesce(sum(usd), 0) FROM spend WHERE incident_id = ?", [incident_id]
            ).fetchone()[0]
        )

    def action_total(self, incident_id: str, kind: str) -> float:
        return float(
            self.con.execute(
                "SELECT coalesce(sum(usd), 0) FROM spend WHERE incident_id = ? AND kind = ?",
                [incident_id, kind],
            ).fetchone()[0]
        )

    def day_total(self, day: dt.date | None = None) -> float:
        day = day or dt.datetime.now(dt.timezone.utc).date()
        return float(
            self.con.execute(
                "SELECT coalesce(sum(usd), 0) FROM spend WHERE CAST(ts AS DATE) = ?", [day]
            ).fetchone()[0]
        )


class Budget:
    """Per-action, per-incident and per-UTC-day caps, checked before each call."""

    def __init__(self, ledger: Ledger, caps: Caps) -> None:
        self.ledger = ledger
        self.caps = caps

    def check(self, incident_id: str, projected: float = 0.0, kind: str = "") -> None:
        if projected < 0:
            raise ValueError("projected cost must be >= 0")
        if self.caps.per_action is not None and projected > self.caps.per_action:
            raise BudgetExceeded(
                f"action cost {projected:.4f} exceeds per-action cap {self.caps.per_action:.4f}"
            )
        spent = self.ledger.incident_total(incident_id)
        if spent + projected > self.caps.per_incident:
            raise BudgetExceeded(
                f"incident {incident_id} spent {spent:.4f} + {projected:.4f} "
                f"> cap {self.caps.per_incident:.4f}"
            )
        day = self.ledger.day_total()
        if day + projected > self.caps.per_day:
            raise BudgetExceeded(
                f"UTC day spent {day:.4f} + {projected:.4f} > cap {self.caps.per_day:.4f}"
            )

    def charge(self, incident_id: str, kind: str, model: str, usd: float, detail: str = "") -> None:
        self.ledger.add(incident_id, kind, model, usd, detail)