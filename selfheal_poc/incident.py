"""Error -> incident normalization, with a two-question Jev router.

The source recipe (healer_flight.py:356-470) does four things this module
copies:

1. **Mask** the error (numbers, ids, hashes, secrets, emails) and
   **fingerprint** it; an exact repeat reuses the earlier decision without
   asking the model again.
2. **Storm cap**: after N new kinds of failure on a pipeline within an hour,
   open one bounded storm group and keep each further failure as a child event
   instead of opening a top-level incident per error.
3. **Two questions in one Jev request**: a ``noul`` ("same root cause as one
   of these incidents?") and a ``choice`` ("which one?"). Clear yes (0.8) with
   a clear pick (0.8) attaches; clear no (0.3 or less) opens a new incident;
   anything in between goes to an LLM. An unsure or invalid answer opens a new
   incident rather than hiding a failure in an old one.
4. **Classify** a new incident: fix / watch / escalate, with an LLM fallback
   and ``unknown`` as the last resort (never auto-code-fix an unclassified
   failure).

The store is DuckDB, so the routing audit is queryable next to the spend
ledger.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from contextlib import contextmanager
from dataclasses import dataclass

import duckdb

MATCH_YES, MATCH_NO, PICK_SURE = 0.8, 0.3, 0.8
CLASS_SURE = 0.8

CLASSES: dict[str, str] = {
    "code_bug": "A bug or schema drift in the pipeline code; a code fix is appropriate.",
    "source_outage": "The upstream source is down, rate-limiting, or returning server errors; watch it.",
    "credentials": "A credential, token, permission or authentication problem; escalate to a human.",
    "unknown": "The root cause is not established; investigate before changing code.",
}

STATUSES = frozenset(
    {"new", "investigating", "fixing", "verifying", "waiting_approval", "resolved", "failed", "parked"}
)
OPEN_STATUSES = ("new", "investigating", "fixing", "verifying", "waiting_approval")
_OPEN_SQL = "(" + ", ".join(f"'{status}'" for status in OPEN_STATUSES) + ")"

_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_HEX = re.compile(r"\b[0-9a-fA-F]{12,}\b")
# Comma-grouped numbers are one token; otherwise a plain integer/decimal.
_NUMBER = re.compile(r"\b\d{1,3}(?:,\d{3})+\b|\b\d+(?:\.\d+)?\b")
_KEYED_ID = re.compile(r"\b(run|request|trace|job|incident|flight|task)_id\s*=\s*\S+", re.I)
_SECRET = re.compile(
    r"(?i)(?:"
    r"authorization\s*:\s*(?:bearer|basic)\s+\S+|"
    r"bearer\s+\S+|"
    r"[\"']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|secret|token)[\"']?\s*[:=]\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\S+)|"
    r"[\"']?passphrase[\"']?\s*[:=]\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\n,;]+)|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----|"
    r"AKIA[0-9A-Z]{16}|"
    r"sk-[A-Za-z0-9_-]{16,}"
    r")",
    re.S,
)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")


def _mask_number(match: re.Match[str]) -> str:
    """Keep stable 3-digit codes (HTTP 429/404/500); mask volatile numbers.

    Volatile: decimals, comma-grouped counts, 1-2 digit row/attempt numbers,
    and 4+ digit ids. A 3-digit number is kept because status and error codes
    live there; a 3-digit row number is a known false negative of the
    heuristic, documented rather than guessed away.
    """
    token = match.group(0)
    if "," in token or "." in token:
        return "<n>"
    if len(token) == 3:
        return token
    return "<n>"


def mask(text: str) -> str:
    """Remove run-specific ids, numbers, credentials and emails."""
    out = _SECRET.sub("<secret>", text)
    out = _EMAIL.sub("<email>", out)
    out = _KEYED_ID.sub(lambda m: f"{m.group(1)}_id=<id>", out)
    out = _UUID.sub("<id>", out)
    out = _HEX.sub("<id>", out)
    out = _NUMBER.sub(_mask_number, out)
    return re.sub(r"\s+", " ", out).strip()


def fingerprint(masked: str) -> str:
    return hashlib.sha1(masked.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Incident:
    id: str
    pipeline: str
    cls: str
    status: str
    fingerprint: str
    failures: int
    storm: bool
    summary: str = ""


class IncidentStore:
    """DuckDB-backed incidents + routing audit."""

    def __init__(self, path: str = ":memory:") -> None:
        self.con = duckdb.connect(path)
        self.con.execute("SET TimeZone = 'UTC'")
        self.con.execute("CREATE SEQUENCE IF NOT EXISTS incident_seq START 1")
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id          VARCHAR PRIMARY KEY,
                pipeline    VARCHAR,
                class       VARCHAR,
                status      VARCHAR,
                fingerprint VARCHAR,
                opened_at   TIMESTAMPTZ,
                last_seen   TIMESTAMPTZ,
                failures    INTEGER,
                storm       BOOLEAN,
                summary     VARCHAR
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_fingerprint (
                incident_id VARCHAR,
                fingerprint VARCHAR,
                pipeline    VARCHAR,
                source      VARCHAR,
                created_at  TIMESTAMPTZ,
                UNIQUE (incident_id, fingerprint)
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS storm_event (
                incident_id VARCHAR,
                fingerprint VARCHAR,
                masked      VARCHAR,
                created_at  TIMESTAMPTZ,
                UNIQUE (incident_id, fingerprint)
            )
            """
        )
        self._migrate()
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS routing (
                ts          TIMESTAMPTZ,
                pipeline    VARCHAR,
                fingerprint VARCHAR,
                incident_id VARCHAR,
                decision    VARCHAR,
                path        VARCHAR,
                same_p      DOUBLE,
                pick_p      DOUBLE,
                detail      VARCHAR
            )
            """
        )

    def _migrate(self) -> None:
        """Upgrade tables created by an older PoC version, atomically."""
        with self._tx():
            incident_cols = {
                row[1] for row in self.con.execute("PRAGMA table_info('incidents')").fetchall()
            }
            if "summary" not in incident_cols:
                self.con.execute("ALTER TABLE incidents ADD COLUMN summary VARCHAR")
            self.con.execute("UPDATE incidents SET summary = '' WHERE summary IS NULL")

            alias_cols = {
                row[1] for row in self.con.execute("PRAGMA table_info('incident_fingerprint')").fetchall()
            }
            if "pipeline" not in alias_cols:
                self.con.execute("ALTER TABLE incident_fingerprint ADD COLUMN pipeline VARCHAR")
            self.con.execute(
                "UPDATE incident_fingerprint a SET pipeline = ("
                "SELECT i.pipeline FROM incidents i WHERE i.id = a.incident_id"
                ") WHERE pipeline IS NULL"
            )
            self.con.execute(
                "INSERT INTO incident_fingerprint (incident_id, fingerprint, pipeline, source, created_at) "
                "SELECT i.id, i.fingerprint, i.pipeline, 'primary', i.opened_at FROM incidents i "
                "WHERE NOT EXISTS (SELECT 1 FROM incident_fingerprint a "
                "WHERE a.incident_id = i.id AND a.fingerprint = i.fingerprint)"
            )
            self.con.execute(
                "DELETE FROM incident_fingerprint WHERE rowid NOT IN ("
                "SELECT max(rowid) FROM incident_fingerprint GROUP BY pipeline, fingerprint)"
            )
            self.con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS incident_fingerprint_owner "
                "ON incident_fingerprint (pipeline, fingerprint)"
            )

            self.con.execute("CREATE SEQUENCE IF NOT EXISTS incident_seq START 1")
            row = self.con.execute(
                "SELECT max(TRY_CAST(regexp_extract(id, '([0-9]+)$', 1) AS INTEGER)) FROM incidents"
            ).fetchone()
            max_id = int(row[0]) if row and row[0] is not None else 0
            if max_id > 0:
                self.con.execute("SELECT setval('incident_seq', ?, true)", [max_id])

    @contextmanager
    def _tx(self):
        self.con.execute("BEGIN")
        try:
            yield
            self.con.execute("COMMIT")
        except Exception:
            self.con.execute("ROLLBACK")
            raise

    def _add_fingerprint(
        self, incident_id: str, fp: str, source: str, now: dt.datetime, pipeline: str
    ) -> None:
        owner = self.con.execute(
            f"SELECT i.id FROM incident_fingerprint a JOIN incidents i ON i.id = a.incident_id "
            f"WHERE a.fingerprint = ? AND i.pipeline = ? AND i.status IN {_OPEN_SQL} LIMIT 1",
            [fp, pipeline],
        ).fetchone()
        if owner and owner[0] != incident_id:
            raise ValueError(f"fingerprint {fp} is already owned by open incident {owner[0]}")
        self.con.execute(
            "INSERT INTO incident_fingerprint "
            "(incident_id, fingerprint, pipeline, source, created_at) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (pipeline, fingerprint) DO UPDATE SET "
            "incident_id = EXCLUDED.incident_id, source = EXCLUDED.source, "
            "created_at = EXCLUDED.created_at",
            [incident_id, fp, pipeline, source, now],
        )

    @staticmethod
    def _now(now: dt.datetime | None) -> dt.datetime:
        return now or dt.datetime.now(dt.timezone.utc)

    def _open_locked(
        self,
        pipeline: str,
        cls: str,
        fp: str,
        now: dt.datetime,
        summary: str,
        storm: bool,
    ) -> str:
        row = self.con.execute("SELECT nextval('incident_seq')").fetchone()
        n = int(row[0]) if row else 0
        inc_id = f"inc-{n}"
        self.con.execute(
            "INSERT INTO incidents VALUES (?, ?, ?, 'new', ?, ?, ?, 1, ?, ?)",
            [inc_id, pipeline, cls, fp, now, now, storm, summary],
        )
        self._add_fingerprint(inc_id, fp, "primary", now, pipeline)
        return inc_id

    def open(
        self,
        pipeline: str,
        cls: str,
        fp: str,
        now: dt.datetime | None = None,
        summary: str = "",
        storm: bool = False,
    ) -> str:
        now = self._now(now)
        with self._tx():
            return self._open_locked(pipeline, cls, fp, now, summary, storm)

    def attach(
        self,
        inc_id: str,
        fp: str,
        now: dt.datetime | None = None,
        storm: bool = False,
        source: str = "attach",
    ) -> None:
        current = self.get(inc_id)
        if current is None:
            raise KeyError(inc_id)
        now = self._now(now)
        with self._tx():
            self.con.execute(
                "UPDATE incidents SET failures = failures + 1, last_seen = ?, storm = storm OR ? WHERE id = ?",
                [now, storm, inc_id],
            )
            self._add_fingerprint(inc_id, fp, source, now, current.pipeline)

    def storm_attach(
        self, pipeline: str, fp: str, masked: str, now: dt.datetime | None = None
    ) -> tuple[str, bool]:
        """Create or reuse the one open storm group and add this child event, atomically."""
        now = self._now(now)
        with self._tx():
            row = self.con.execute(
                f"SELECT id FROM incidents WHERE pipeline = ? AND storm = TRUE AND status IN {_OPEN_SQL} "
                "ORDER BY opened_at DESC LIMIT 1",
                [pipeline],
            ).fetchone()
            if row:
                inc, created = row[0], False
            else:
                inc = self._open_locked(
                    pipeline, "unknown", f"storm:{pipeline}", now, "storm group", True
                )
                self.con.execute("UPDATE incidents SET failures = 0 WHERE id = ?", [inc])
                created = True
            self.con.execute(
                "INSERT INTO storm_event SELECT ?, ?, ?, ? WHERE NOT EXISTS ("
                "SELECT 1 FROM storm_event WHERE incident_id = ? AND fingerprint = ?)",
                [inc, fp, masked, now, inc, fp],
            )
            self.con.execute(
                "UPDATE incidents SET failures = failures + 1, last_seen = ? WHERE id = ?", [now, inc]
            )
        return inc, created

    def storm_event_count(self, inc_id: str) -> int:
        return int(
            self.con.execute("SELECT count(*) FROM storm_event WHERE incident_id = ?", [inc_id]).fetchone()[0]
        )

    def count_open(self, pipeline: str) -> int:
        return int(
            self.con.execute(
                f"SELECT count(*) FROM incidents WHERE pipeline = ? AND status IN {_OPEN_SQL}", [pipeline]
            ).fetchone()[0]
        )

    def by_fingerprint(self, pipeline: str, fp: str) -> str | None:
        row = self.con.execute(
            f"""
            SELECT id FROM (
                SELECT id, opened_at FROM incidents
                WHERE pipeline = ? AND fingerprint = ? AND status IN {_OPEN_SQL}
                UNION
                SELECT i.id, i.opened_at FROM incidents i
                JOIN incident_fingerprint a ON i.id = a.incident_id
                WHERE i.pipeline = ? AND a.fingerprint = ? AND i.status IN {_OPEN_SQL}
            ) ORDER BY opened_at DESC LIMIT 1
            """,
            [pipeline, fp, pipeline, fp],
        ).fetchone()
        return row[0] if row else None

    def transition(self, inc_id: str, status: str, reason: str = "", now: dt.datetime | None = None) -> None:
        """Record a status change; a resolved incident is no longer a routing target."""
        if status not in STATUSES:
            raise ValueError(f"invalid incident status {status!r}")
        current = self.get(inc_id)
        if current is None:
            raise KeyError(inc_id)
        now = self._now(now)
        with self._tx():
            self.con.execute("UPDATE incidents SET status = ?, last_seen = ? WHERE id = ?", [status, now, inc_id])
            self.con.execute(
                "INSERT INTO routing VALUES (?, ?, ?, ?, 'transition', 'status', NULL, NULL, ?)",
                [now, current.pipeline, current.fingerprint, inc_id, f"{current.status}->{status}: {reason}"],
            )

    def candidates(self, pipeline: str) -> list[Incident]:
        rows = self.con.execute(
            f"SELECT id, pipeline, class, status, fingerprint, failures, storm, COALESCE(summary, '') AS summary FROM incidents "
            f"WHERE pipeline = ? AND status IN {_OPEN_SQL} ORDER BY opened_at",
            [pipeline],
        ).fetchall()
        return [Incident(*r) for r in rows]

    def newest_open(self, pipeline: str) -> Incident | None:
        row = self.con.execute(
            f"SELECT id, pipeline, class, status, fingerprint, failures, storm, COALESCE(summary, '') AS summary FROM incidents "
            f"WHERE pipeline = ? AND status IN {_OPEN_SQL} ORDER BY opened_at DESC LIMIT 1",
            [pipeline],
        ).fetchone()
        return Incident(*row) if row else None

    def count_new_kinds_last_hour(self, pipeline: str, now: dt.datetime | None = None) -> int:
        now = self._now(now)
        since = now - dt.timedelta(hours=1)
        return int(
            self.con.execute(
                "SELECT count(DISTINCT fingerprint) FROM incidents WHERE pipeline = ? AND opened_at >= ?",
                [pipeline, since],
            ).fetchone()[0]
        )

    def get(self, inc_id: str) -> Incident | None:
        row = self.con.execute(
            "SELECT id, pipeline, class, status, fingerprint, failures, storm, COALESCE(summary, '') AS summary FROM incidents WHERE id = ?",
            [inc_id],
        ).fetchone()
        return Incident(*row) if row else None

    def log_route(
        self,
        pipeline: str,
        fp: str,
        inc_id: str,
        decision: str,
        path: str,
        same_p: float | None,
        pick_p: float | None,
        detail: str = "",
        now: dt.datetime | None = None,
    ) -> None:
        self.con.execute(
            "INSERT INTO routing VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [self._now(now), pipeline, fp, inc_id, decision, path, same_p, pick_p, detail],
        )

    def routes(self) -> list[tuple]:
        return self.con.execute("SELECT * FROM routing ORDER BY ts").fetchall()


@dataclass(frozen=True)
class Failure:
    pipeline: str
    message: str
    source: str = ""


@dataclass(frozen=True)
class RouteResult:
    decision: str  # "attach" | "new"
    incident_id: str
    path: str
    masked: str
    fingerprint: str
    same_p: float | None = None
    pick_p: float | None = None
    detail: str = ""


def _state(pipeline: str, masked: str, candidates: list[Incident]) -> str:
    lines = [f"Pipeline: {pipeline}", f"New failure: {masked}", "", "Current incidents:"]
    for c in candidates:
        lines.append(
            f"- {c.id} | class={c.cls} | status={c.status} | failures={c.failures} | error={c.summary[:120]}"
        )
    return "\n".join(lines)


def _questions(candidates: list[Incident]) -> dict:
    return {
        "same": {
            "type": "noul",
            "instructions": "Does the new failure have the same root cause as one of the current incidents?",
        },
        "pick": {
            "type": "choice",
            "instructions": "Which incident has the same root cause? Pick new_incident if none does.",
            "criteria": {
                **{c.id: f"{c.cls}, status {c.status}, {c.failures} failures" for c in candidates},
                "new_incident": "None of these; open a new incident.",
            },
        },
    }


def classify(masked: str, jev, llm=None) -> tuple[str, str]:
    q = {
        "class": {
            "type": "choice",
            "instructions": "Which class best describes this data pipeline failure?",
            "criteria": dict(CLASSES),
        }
    }
    label, conf = None, None
    try:
        ans = jev.ask(masked, q)
        label, conf = ans.choice("class")
    except Exception:
        pass
    if label in CLASSES and (conf or 0.0) >= CLASS_SURE:
        return label, f"jev {label} {conf:.2f}"
    if llm is not None:
        try:
            out = llm.classify(masked)
            if out in CLASSES:
                return out, f"llm {out}"
        except Exception:
            pass
    return "unknown", "default unknown"


def route(
    failure: Failure,
    store: IncidentStore,
    jev,
    llm=None,
    now: dt.datetime | None = None,
    storm_limit: int = 5,
) -> RouteResult:
    masked = mask(failure.message)
    fp = fingerprint(masked)

    # 1. Exact repeat: reuse the earlier decision, no model call.
    prev = store.by_fingerprint(failure.pipeline, fp)
    if prev:
        store.attach(prev, fp, now, source="repeat")
        store.log_route(failure.pipeline, fp, prev, "attach", "repeat", None, None, "exact repeat", now)
        return RouteResult("attach", prev, "repeat", masked, fp, detail="exact repeat")

    # 2. Storm cap: one bounded group per pipeline/window; child events are kept.
    if store.count_new_kinds_last_hour(failure.pipeline, now) >= storm_limit:
        inc, created = store.storm_attach(failure.pipeline, fp, masked, now)
        decision = "new" if created else "attach"
        store.log_route(
            failure.pipeline,
            fp,
            inc,
            decision,
            "storm",
            None,
            None,
            "storm cap: one bounded group, root cause unknown",
            now,
        )
        return RouteResult(decision, inc, "storm", masked, fp, detail="storm cap")

    candidates = store.candidates(failure.pipeline)

    # 3. No open incident: classify and open one.
    if not candidates:
        cls, how = classify(masked, jev, llm)
        inc = store.open(failure.pipeline, cls, fp, now, summary=masked)
        store.log_route(failure.pipeline, fp, inc, "new", "first", None, None, how, now)
        return RouteResult("new", inc, "first", masked, fp, detail=how)

    # 4. Two questions in one request.
    try:
        ans = jev.ask(_state(failure.pipeline, masked, candidates), _questions(candidates))
        same_p = ans.prob("same")
        pick, pick_p = ans.choice("pick")
    except Exception as e:
        cls, how = classify(masked, jev, llm)
        inc = store.open(failure.pipeline, cls, fp, now, summary=masked)
        store.log_route(failure.pipeline, fp, inc, "new", "jev_error", None, None, f"{type(e).__name__}: {e}", now)
        return RouteResult("new", inc, "jev_error", masked, fp, detail=how)

    ids = {c.id for c in candidates}

    if same_p is not None and same_p >= MATCH_YES and pick in ids and (pick_p or 0.0) >= PICK_SURE:
        store.attach(pick, fp, now, source="jev_attach")
        store.log_route(failure.pipeline, fp, pick, "attach", "jev_attach", same_p, pick_p, "clear yes + clear pick", now)
        return RouteResult("attach", pick, "jev_attach", masked, fp, same_p, pick_p, "clear yes + clear pick")

    if same_p is not None and same_p <= MATCH_NO:
        cls, how = classify(masked, jev, llm)
        inc = store.open(failure.pipeline, cls, fp, now, summary=masked)
        store.log_route(failure.pipeline, fp, inc, "new", "jev_new", same_p, pick_p, how, now)
        return RouteResult("new", inc, "jev_new", masked, fp, same_p, pick_p, how)

    # 5. Unsure: LLM picks, but an invalid/unsure answer opens a new incident.
    if llm is not None:
        try:
            out = llm.route(masked, candidates)
            if out in ids:
                store.attach(out, fp, now, source="llm_attach")
                store.log_route(failure.pipeline, fp, out, "attach", "llm_attach", same_p, pick_p, "llm pick", now)
                return RouteResult("attach", out, "llm_attach", masked, fp, same_p, pick_p, "llm pick")
            if out == "new_incident":
                cls, how = classify(masked, jev, llm)
                inc = store.open(failure.pipeline, cls, fp, now, summary=masked)
                store.log_route(failure.pipeline, fp, inc, "new", "llm_new", same_p, pick_p, how, now)
                return RouteResult("new", inc, "llm_new", masked, fp, same_p, pick_p, how)
        except Exception:
            pass

    cls, how = classify(masked, jev, llm)
    inc = store.open(failure.pipeline, cls, fp, now, summary=masked)
    store.log_route(failure.pipeline, fp, inc, "new", "unsure_new", same_p, pick_p, how, now)
    return RouteResult("new", inc, "unsure_new", masked, fp, same_p, pick_p, how)