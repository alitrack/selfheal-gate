"""Three-tier spend ledger, backed by DuckDB.

The source recipe enforces BUDGET_USD per incident and DAILY_BUDGET_USD per
UTC day *while the agent works* (healer_flight.py:77-78, 2399). This module
keeps the same shape and adds a per-action cap so a single gate call can be
bounded too.

Every actual model call gets a ``reserve`` / ``settle`` pair. A reservation is
written *before* the call, so a second call cannot be authorised against a
stale total; a failed call is marked ``unknown`` with the reserved amount still
counted, never silently zero. Reads are sums over rows, never stored copies.

Every check is fail-closed: if the ledger cannot be read, the caller must not
run the action. ``Budget.check`` raises ``BudgetExceeded`` instead of returning
a boolean so a forgotten check cannot silently pass.
"""

from __future__ import annotations

import datetime as dt
import math
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

import duckdb


def _amount(value: float, name: str) -> float:
    """Reject bool, NaN, Infinity and negative money before it reaches a sum."""
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{name} must be finite and >= 0")
    return number


class BudgetExceeded(RuntimeError):
    """Raised before an action when its projected cost would cross a cap."""


@dataclass(frozen=True)
class Caps:
    per_action: float | None = None
    per_incident: float = 10.0
    per_day: float = 20.0

    def __post_init__(self) -> None:
        if self.per_action is not None:
            object.__setattr__(self, "per_action", _amount(self.per_action, "per_action"))
        object.__setattr__(self, "per_incident", _amount(self.per_incident, "per_incident"))
        object.__setattr__(self, "per_day", _amount(self.per_day, "per_day"))


class Ledger:
    """Spend log: reservations, settlements, and unknown outcomes.

    ``reserved`` rows are written before a call and count toward the caps;
    ``settled`` rows carry the actual cost; ``unknown`` rows keep the reserved
    amount and record why the outcome could not be measured.
    """

    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.RLock()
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
                detail      VARCHAR,
                call_id     VARCHAR,
                status      VARCHAR
            )
            """
        )
        self._migrate()

    def _migrate(self) -> None:
        """Add call_id/status to a ledger created by an older PoC version."""
        existing = {row[1] for row in self.con.execute("PRAGMA table_info('spend')").fetchall()}
        for name, sql_type in (("call_id", "VARCHAR"), ("status", "VARCHAR")):
            if name not in existing:
                self.con.execute(f"ALTER TABLE spend ADD COLUMN {name} {sql_type}")

    @contextmanager
    def locked(self) -> Iterator[None]:
        with self._lock:
            yield

    def add(self, incident_id: str, kind: str, model: str, usd: float, detail: str = "") -> None:
        """Legacy direct write: a settled row with no call id (tests/imports)."""
        usd = _amount(usd, "usd")
        with self._lock:
            self.con.execute(
                "INSERT INTO spend VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [dt.datetime.now(dt.timezone.utc), incident_id, kind, model, usd, detail, None, "settled"],
            )

    def reserve(self, incident_id: str, kind: str, model: str, projected: float, detail: str = "") -> str:
        """Write a reservation before the call; return its call id."""
        projected = _amount(projected, "projected")
        call_id = uuid.uuid4().hex
        with self._lock:
            self.con.execute(
                "INSERT INTO spend VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    dt.datetime.now(dt.timezone.utc),
                    incident_id,
                    kind,
                    model,
                    float(projected),
                    detail,
                    call_id,
                    "reserved",
                ],
            )
        return call_id

    def settle(self, call_id: str, usd: float, detail: str = "") -> None:
        usd = _amount(usd, "usd")
        with self._lock:
            self.con.execute(
                "UPDATE spend SET usd = ?, status = 'settled', detail = ? WHERE call_id = ?",
                [usd, detail, call_id],
            )

    def unknown(self, call_id: str, detail: str = "") -> None:
        """Keep the reserved amount; record that the outcome could not be measured."""
        with self._lock:
            self.con.execute(
                "UPDATE spend SET status = 'unknown', detail = ? WHERE call_id = ?",
                [detail, call_id],
            )

    def incident_total(self, incident_id: str) -> float:
        with self._lock:
            total = float(
                self.con.execute(
                    "SELECT coalesce(sum(usd), 0) FROM spend WHERE incident_id = ?", [incident_id]
                ).fetchone()[0]
            )
        if not math.isfinite(total):
            raise RuntimeError("ledger incident total is not finite")
        return total

    def action_total(self, incident_id: str, kind: str) -> float:
        with self._lock:
            total = float(
                self.con.execute(
                    "SELECT coalesce(sum(usd), 0) FROM spend WHERE incident_id = ? AND kind = ?",
                    [incident_id, kind],
                ).fetchone()[0]
            )
        if not math.isfinite(total):
            raise RuntimeError("ledger action total is not finite")
        return total

    def day_total(self, day: dt.date | None = None) -> float:
        day = day or dt.datetime.now(dt.timezone.utc).date()
        with self._lock:
            total = float(
                self.con.execute(
                    "SELECT coalesce(sum(usd), 0) FROM spend WHERE CAST(ts AS DATE) = ?", [day]
                ).fetchone()[0]
            )
        if not math.isfinite(total):
            raise RuntimeError("ledger day total is not finite")
        return total

    def rows(self) -> list[tuple]:
        with self._lock:
            return self.con.execute("SELECT * FROM spend ORDER BY ts").fetchall()


class Budget:
    """Per-action, per-incident and per-UTC-day caps, checked before each call."""

    def __init__(self, ledger: Ledger, caps: Caps) -> None:
        self.ledger = ledger
        self.caps = caps

    def check(self, incident_id: str, projected: float = 0.0, kind: str = "") -> None:
        projected = _amount(projected, "projected")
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

    def reserve(self, incident_id: str, kind: str, model: str, projected: float = 0.0, detail: str = "") -> str:
        """Check and reserve atomically (in-process), before the call."""
        projected = _amount(projected, "projected")
        with self.ledger.locked():
            self.check(incident_id, projected, kind)
            return self.ledger.reserve(incident_id, kind, model, projected, detail)

    def settle(self, call_id: str, usd: float, detail: str = "") -> None:
        self.ledger.settle(call_id, usd, detail)

    def unknown(self, call_id: str, detail: str = "") -> None:
        self.ledger.unknown(call_id, detail)
