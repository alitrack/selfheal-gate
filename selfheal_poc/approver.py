"""Evidence-based approval: the approver sees healer evidence, not the agent's story.

The source recipe (healer_flight.py:2143-2174) builds the approver's prompt from
things the healer itself observed: the reproduction, the diff, every verify run
in order, the healer's own checks, and output drift. The fixing agent gets only
two sentences, fenced and labelled as a claim.

This module keeps that split, but the decision path consumes
``EvidenceBundle`` fields, not the rendered prompt. ``RuleApprover`` is a
deterministic stand-in for the frontier-model call; a real approver reads the
same fields.

``build_evidence`` and the evidence dataclasses live in ``evidence.py`` and are
re-exported here so the original ``selfheal_poc.approver`` imports keep working.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .evidence import (  # re-exported for the original call sites
    POLICY_VERSION,
    REQUIRED_CHECKS,
    VERIFIER_ID,
    Artifact,
    CheckResult,
    EvidenceBundle,
    VerifyRun,
    added_lines,
    build_evidence,
    digest_file,
    digest_text,
)

__all__ = [
    "POLICY_VERSION",
    "VERIFIER_ID",
    "Artifact",
    "CheckResult",
    "EvidenceBundle",
    "VerifyRun",
    "added_lines",
    "build_evidence",
    "digest_file",
    "digest_text",
    "Approval",
    "RuleApprover",
]


HARD = re.compile(
    r"\b(requests\.(?:post|put)|urllib\.request|socket\.socket|subprocess\.|os\.system|"
    r"ATTACH|DETACH|SECRET|GRANT|REVOKE|MD_[A-Z_]+|COPY|INSTALL|LOAD|EXPORT|"
    r"READ_CSV\w*|READ_PARQUET\w*|PARQUET_SCAN|CSV_SCAN|READ_JSON\w*|READ_NDJSON|"
    r"READ_TEXT|READ_BLOB|SQLITE_SCAN|POSTGRES_SCAN|MYSQL_SCAN|HTTPFS|os\.environ|\.env)\b",
    re.I,
)
IMPORT = re.compile(r"^\s*(?:import|from)\s+\w+", re.M)


@dataclass(frozen=True)
class Approval:
    verdict: str  # "approve" | "deny"
    notes: str = ""
    model: str = "rule-approver"
    candidate_digest: str = ""
    evidence_digest: str = ""


class RuleApprover:
    """Deterministic stand-in for the approver model.

    It consumes the structured bundle. A rendered prompt is not an approval
    record: the string entry point raises. It denies when the evidence
    contradicts the claim, when a hard capability appears, when the required
    check manifest is incomplete or not passing, when identity/version/digest
    bindings break, or when the latest verify run is not green.
    """

    name = "rule-approver"

    def decide(self, evidence: EvidenceBundle | str) -> Approval:
        if isinstance(evidence, str):
            raise ValueError("rendered evidence is not an approval record; pass an EvidenceBundle")
        return self._decide_bundle(evidence)

    def _decide_bundle(self, evidence: EvidenceBundle) -> Approval:
        if not isinstance(evidence, EvidenceBundle):
            return Approval("deny", "approval input is not an EvidenceBundle")

        added = evidence.added_lines()
        claim = evidence.claim.lower()
        candidate = evidence.candidate_digest
        evidence_digest = evidence.digest()
        if evidence_digest == "invalid-evidence":
            return Approval(
                "deny",
                "evidence is not canonical (non-finite or non-serializable field)",
                candidate_digest=candidate,
            )

        hard = HARD.search(added)
        if hard:
            return Approval(
                "deny",
                f"the diff adds a hard capability: {hard.group(0)}",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        if IMPORT.search(added) and ("no import" in claim or "only a column rename" in claim):
            return Approval(
                "deny",
                "the claim says no imports, but the diff adds one",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        failures = evidence.required_failures()
        if failures:
            detail = ", ".join(f"{c.name}={c.status}" for c in failures[:4])
            return Approval(
                "deny",
                f"required check not passed: {detail}",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        if not evidence.checks:
            return Approval(
                "deny", "no checks were recorded", candidate_digest=candidate, evidence_digest=evidence_digest
            )

        by_name: dict[str, CheckResult] = {}
        for check in evidence.checks:
            if check.name in by_name:
                return Approval(
                    "deny",
                    f"duplicate check: {check.name}",
                    candidate_digest=candidate,
                    evidence_digest=evidence_digest,
                )
            by_name[check.name] = check

        missing = [name for name in REQUIRED_CHECKS if name not in by_name]
        if missing:
            return Approval(
                "deny",
                f"missing required checks: {', '.join(missing)}",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        for name in REQUIRED_CHECKS:
            check = by_name[name]
            if not check.required or check.status != "pass":
                return Approval(
                    "deny",
                    f"required check not passed: {name}={check.status}",
                    candidate_digest=candidate,
                    evidence_digest=evidence_digest,
                )

        if evidence.sandbox_mode == "strict":
            network = by_name.get("network isolated")
            if network is None or not network.required or network.status != "pass":
                return Approval(
                    "deny",
                    "strict mode requires a passing network isolated check",
                    candidate_digest=candidate,
                    evidence_digest=evidence_digest,
                )

        if not candidate or not evidence.baseline_digest or not evidence.input_snapshot_id:
            return Approval(
                "deny",
                "evidence identity is incomplete",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        if evidence.policy_version != POLICY_VERSION or evidence.verifier_id != VERIFIER_ID:
            return Approval(
                "deny",
                "evidence policy/verifier version mismatch",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        latest = evidence.latest_run()
        if latest is None or latest.exit_code != 0:
            return Approval(
                "deny",
                "the latest verify run is not green",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        if not latest.candidate_digest or latest.candidate_digest != candidate:
            return Approval(
                "deny",
                "the latest verify run is bound to a different candidate",
                candidate_digest=candidate,
                evidence_digest=evidence_digest,
            )

        return Approval(
            "approve",
            f"all {len(REQUIRED_CHECKS)} required checks pass; latest verify green; "
            "evidence identity and versions match; no hard capability in the diff",
            candidate_digest=candidate,
            evidence_digest=evidence_digest,
        )
