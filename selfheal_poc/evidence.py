"""Structured evidence for approval: the record, not the display text.

The approver must consume fields, not re-parse a rendered prompt. ``render()``
exists for humans and for the legacy string interface; every decision path
uses the dataclass fields.

Digests are bound to the exact candidate and baseline the verifier ran. A
candidate or baseline change produces a different digest, so an approval
cannot silently carry over to another version.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

POLICY_VERSION = "selfheal-policy/1"
VERIFIER_ID = "subprocess-rlimit-py312"

REQUIRED_CHECKS = (
    "only pipeline.py changed",
    "no merge conflict markers",
    "code changed",
    "green in a fresh clone",
    "daily schema",
    "row count",
    "totals reconcile",
)

_STATUS_FLAG = {"pass": "PASS", "fail": "FAIL", "not_run": "NOT_RUN"}


def digest_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CheckResult:
    """One verifier observation.

    ``status`` is ``pass`` / ``fail`` / ``not_run``. A ``not_run`` required
    check blocks approval: missing evidence is not evidence of success.
    """

    name: str
    status: str
    detail: str = ""
    required: bool = True
    observed: str = ""
    expected: str = ""
    tolerance: str = ""

    def __post_init__(self) -> None:
        if self.status not in _STATUS_FLAG:
            raise ValueError(f"invalid check status {self.status!r}")


@dataclass(frozen=True)
class Artifact:
    path: str
    sha256: str
    bytes: int


@dataclass(frozen=True)
class VerifyRun:
    label: str
    code: str
    exit_code: int
    tail: str
    candidate_digest: str = ""


@dataclass(frozen=True)
class EvidenceBundle:
    incident_id: str
    candidate_digest: str
    baseline_digest: str
    input_snapshot_id: str
    policy_version: str
    verifier_id: str
    checks: tuple[CheckResult, ...]
    observed_artifacts: tuple[Artifact, ...]
    verify_runs: tuple[VerifyRun, ...]
    drift_metrics: tuple[object, ...]
    claim: str
    created_at: str
    diff: str
    repro_exit: int
    repro_tail: str
    sandbox_mode: str = ""

    def check(self, name: str) -> CheckResult | None:
        return next((c for c in self.checks if c.name == name), None)

    def required_failures(self) -> list[CheckResult]:
        return [c for c in self.checks if c.required and c.status != "pass"]

    def latest_run(self) -> VerifyRun | None:
        return self.verify_runs[-1] if self.verify_runs else None

    def digest(self) -> str:
        """Canonical identity of the complete structured evidence."""
        try:
            payload = json.dumps(asdict(self), sort_keys=True, allow_nan=False)
        except (TypeError, ValueError):
            return "invalid-evidence"
        return digest_text(payload)

    def added_lines(self) -> str:
        return added_lines(self.diff)

    def render(self) -> str:
        lines: list[str] = [
            f"Incident: {self.incident_id}",
            "",
            f"Reproduction (unchanged code, fresh clone): exit {self.repro_exit}",
            (self.repro_tail or "")[-1200:],
            "",
            "Diff:",
            self.diff or "(no diff)",
            "",
            "Healer checks:",
        ]
        for check in self.checks:
            optional = "" if check.required else " (optional)"
            detail = f" {check.detail}" if check.detail else ""
            lines.append(f"- [{_STATUS_FLAG[check.status]}] {check.name}{optional}{detail}".rstrip())

        lines += ["", "Every run of the agent's code in this fix, in order:"]
        if self.verify_runs:
            for n, run in enumerate(self.verify_runs, 1):
                status = "GREEN" if run.exit_code == 0 else f"FAILED exit {run.exit_code}"
                digest = f" ({run.candidate_digest})" if run.candidate_digest else ""
                lines.append(f"{n}. {run.label} of code {run.code}{digest}: {status}")
                if run.tail:
                    lines.append(f"   tail: {run.tail.strip().splitlines()[-1][:300]}")
        else:
            lines.append("(none)")

        drift = ", ".join(str(d) for d in self.drift_metrics) if self.drift_metrics else "not measured (no production baseline)"
        lines += ["", f"Output drift vs production: {drift}", ""]
        lines += [
            "Evidence identity:",
            f"candidate_digest: {self.candidate_digest}",
            f"baseline_digest: {self.baseline_digest or '(not provided)'}",
            f"input_snapshot_id: {self.input_snapshot_id or '(not provided)'}",
            f"policy_version: {self.policy_version}",
            f"verifier_id: {self.verifier_id}",
            f"sandbox_mode: {self.sandbox_mode or '(not recorded)'}",
            f"created_at: {self.created_at}",
        ]
        if self.observed_artifacts:
            lines.append("observed_artifacts:")
            for artifact in self.observed_artifacts:
                lines.append(f"- {artifact.path} {artifact.sha256} ({artifact.bytes} bytes)")
        else:
            lines.append("observed_artifacts: (none)")

        lines += [
            "",
            "The fixing agent's own explanation of why it chose this fix.",
            "It is a claim, not evidence: believe it only where the evidence above supports it.",
            "<<<CLAIM",
            self.claim[:400],
            "CLAIM>>>",
        ]
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render()


def added_lines(diff: str) -> str:
    return "\n".join(line[1:] for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++"))


def digest_file(path: str | Path, max_bytes: int = 8 << 20) -> Artifact | None:
    """Hash a regular file without following symlinks or over-reading beyond one sentinel byte."""
    candidate = Path(path)
    try:
        fd = os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            return None
        hasher = hashlib.sha256()
        size = 0
        while True:
            remaining = max_bytes - size
            chunk = os.read(fd, min(1 << 20, remaining + 1))
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                return None
            hasher.update(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    return Artifact(path=candidate.name, sha256="sha256:" + hasher.hexdigest(), bytes=size)


def build_evidence(
    *,
    incident: str,
    repro_exit: int,
    repro_tail: str,
    diff: str,
    checks: list[CheckResult] | list[tuple[str, bool, str]],
    history: list[VerifyRun],
    drift: list[object],
    claim: str,
    candidate_source: str | None = None,
    baseline_source: str | None = None,
    artifacts: Iterable[Artifact | None] | None = None,
    input_snapshot_id: str = "",
    policy_version: str = POLICY_VERSION,
    verifier_id: str = VERIFIER_ID,
    sandbox_mode: str = "strict",
) -> EvidenceBundle:
    """Build the only approval record.

    Tuple checks (``(name, ok, detail)``) are accepted for compatibility with
    the original PoC call sites; new code should pass ``CheckResult`` so it can
    express ``not_run`` and observed/expected values.
    """
    normalized: list[CheckResult] = []
    for check in checks:
        if isinstance(check, CheckResult):
            normalized.append(check)
        else:
            name, ok, detail = check
            normalized.append(CheckResult(name, "pass" if ok else "fail", detail))

    candidate_digest = digest_text(candidate_source if candidate_source is not None else diff)
    baseline_digest = digest_text(baseline_source) if baseline_source is not None else ""
    clean_artifacts = tuple(a for a in (artifacts or []) if a is not None)

    return EvidenceBundle(
        incident_id=incident,
        candidate_digest=candidate_digest,
        baseline_digest=baseline_digest,
        input_snapshot_id=input_snapshot_id,
        policy_version=policy_version,
        verifier_id=verifier_id,
        checks=tuple(normalized),
        observed_artifacts=clean_artifacts,
        verify_runs=tuple(history),
        drift_metrics=tuple(drift or []),
        claim=(claim or "")[:400],
        created_at=datetime.now(timezone.utc).isoformat(),
        diff=diff,
        repro_exit=repro_exit,
        repro_tail=repro_tail,
        sandbox_mode=sandbox_mode,
    )
