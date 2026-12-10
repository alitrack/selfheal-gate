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


def _section(text: str, start: str, end: str) -> str:
    match = re.search(re.escape(start) + r"(.*?)" + re.escape(end), text, re.S)
    return match.group(1).strip() if match else ""


HARD = re.compile(
    r"\b(requests\.(?:post|put)|urllib\.request|socket\.socket|subprocess\.|os\.system|ATTACH|SECRET|GRANT|MD_[A-Z_]+|os\.environ|\.env)\b"
)
IMPORT = re.compile(r"^\s*(?:import|from)\s+\w+", re.M)


@dataclass(frozen=True)
class Approval:
    verdict: str  # "approve" | "deny"
    notes: str = ""
    model: str = "rule-approver"
    candidate_digest: str = ""


class RuleApprover:
    """Deterministic stand-in for the approver model.

    It reads the same evidence a real model would read. It denies when the
    evidence contradicts the claim, when a hard capability appears, when a
    required check did not pass (``fail`` or ``not_run``), or when the latest
    verify run is not green.
    """

    name = "rule-approver"

    def decide(self, evidence: EvidenceBundle | str) -> Approval:
        if isinstance(evidence, str):  # legacy rendered-prompt interface
            return self._decide_text(evidence)
        return self._decide_bundle(evidence)

    def _decide_bundle(self, evidence: EvidenceBundle) -> Approval:
        added = evidence.added_lines()
        claim = evidence.claim.lower()

        hard = HARD.search(added)
        if hard:
            return Approval(
                "deny",
                f"the diff adds a hard capability: {hard.group(0)}",
                candidate_digest=evidence.candidate_digest,
            )

        if IMPORT.search(added) and ("no import" in claim or "only a column rename" in claim):
            return Approval(
                "deny",
                "the claim says no imports, but the diff adds one",
                candidate_digest=evidence.candidate_digest,
            )

        failures = evidence.required_failures()
        if failures:
            detail = ", ".join(f"{c.name}={c.status}" for c in failures[:4])
            return Approval(
                "deny",
                f"required check not passed: {detail}",
                candidate_digest=evidence.candidate_digest,
            )

        if not evidence.checks:
            return Approval("deny", "no checks were recorded", candidate_digest=evidence.candidate_digest)

        latest = evidence.latest_run()
        if latest is None or latest.exit_code != 0:
            return Approval(
                "deny",
                "the latest verify run is not green",
                candidate_digest=evidence.candidate_digest,
            )

        required = [check for check in evidence.checks if check.required]
        return Approval(
            "approve",
            f"all {len(required)} required checks pass; latest verify green; no hard capability in the diff",
            candidate_digest=evidence.candidate_digest,
        )

    def _decide_text(self, evidence: str) -> Approval:
        diff = _section(evidence, "Diff:\n", "\n\nHealer checks:")
        added = added_lines(diff)
        claim = _section(evidence, "<<<CLAIM\n", "\nCLAIM>>>")
        claim_l = claim.lower()

        hard = HARD.search(added)
        if hard:
            return Approval("deny", f"the diff adds a hard capability: {hard.group(0)}")

        if IMPORT.search(added) and ("no import" in claim_l or "only a column rename" in claim_l):
            return Approval("deny", "the claim says no imports, but the diff adds one")

        checks = _section(evidence, "Healer checks:\n", "\n\nEvery run").lower()
        if "fail" in checks or "not_run" in checks:
            return Approval("deny", "a required healer check did not pass")

        runs = _section(evidence, "Every run of the agent's code in this fix, in order:\n", "\n\nOutput drift")
        run_lines = [line for line in runs.splitlines() if re.match(r"\d+\.", line.strip())]
        if not run_lines or not run_lines[-1].strip().endswith("GREEN"):
            return Approval("deny", "the latest verify run is not green")

        return Approval("approve", "checks and latest verify are green; no hard capability in the diff")
