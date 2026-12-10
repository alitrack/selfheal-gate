"""Evidence-based approval: the approver sees healer evidence, not the agent's story.

The source recipe (healer_flight.py:2143-2174) builds the approver's prompt from
things the healer itself observed: the reproduction, the diff, every verify run
in order, the healer's own checks, and output drift. The fixing agent gets only
two sentences, fenced and labelled as a claim.

This module keeps that split. `build_evidence` is the only way to make an
approver prompt, and it accepts exactly the healer-observed fields plus the
claim. `RuleApprover` is a deterministic stand-in for the frontier-model call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class VerifyRun:
    label: str
    code: str
    exit_code: int
    tail: str


def added_lines(diff: str) -> str:
    return "\n".join(line[1:] for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++"))


def build_evidence(
    *,
    incident: str,
    repro_exit: int,
    repro_tail: str,
    diff: str,
    checks: list[tuple[str, bool, str]],
    history: list[VerifyRun],
    drift: list[str],
    claim: str,
) -> str:
    parts = [
        f"Incident: {incident}",
        "",
        f"Reproduction (unchanged code, fresh clone): exit {repro_exit}",
        (repro_tail or "")[-1200:],
        "",
        "Diff:",
        diff or "(no diff)",
        "",
        "Healer checks:",
        *[f"- {name}: {'ok' if ok else 'fail'} {detail}".rstrip() for name, ok, detail in checks],
        "",
        "Every run of the agent's code in this fix, in order:",
    ]
    if history:
        for n, run in enumerate(history, 1):
            status = "GREEN" if run.exit_code == 0 else f"FAILED exit {run.exit_code}"
            parts.append(f"{n}. {run.label} of code {run.code}: {status}")
            if run.tail:
                parts.append(f"   tail: {run.tail.strip().splitlines()[-1][:300]}")
    else:
        parts.append("(none)")
    parts += [
        "",
        f"Output drift vs production: {', '.join(drift) if drift else 'none beyond tolerance'}",
        "",
        "The fixing agent's own explanation of why it chose this fix.",
        "It is a claim, not evidence: believe it only where the evidence above supports it.",
        "<<<CLAIM",
        (claim or "")[:400],
        "CLAIM>>>",
    ]
    return "\n".join(parts)


def _section(text: str, start: str, end: str) -> str:
    m = re.search(re.escape(start) + r"(.*?)" + re.escape(end), text, re.S)
    return m.group(1).strip() if m else ""


HARD = re.compile(r"\b(requests\.(?:post|put)|urllib\.request|socket\.socket|subprocess\.|os\.system|ATTACH|SECRET|GRANT|MD_[A-Z_]+|os\.environ|\.env)\b")
IMPORT = re.compile(r"^\s*(?:import|from)\s+\w+", re.M)


@dataclass(frozen=True)
class Approval:
    verdict: str  # "approve" | "deny"
    notes: str = ""
    model: str = "rule-approver"


class RuleApprover:
    """Deterministic stand-in for the approver model.

    It reads the same evidence string a real model would read. It denies when
    the diff contradicts the claim, when a hard capability appears, when the
    healer checks failed, or when the latest verify run is not green.
    """

    name = "rule-approver"

    def decide(self, evidence: str) -> Approval:
        diff = _section(evidence, "Diff:\n", "\n\nHealer checks:")
        added = added_lines(diff)
        claim = _section(evidence, "<<<CLAIM\n", "\nCLAIM>>>")
        claim_l = claim.lower()

        if HARD.search(added):
            return Approval("deny", f"the diff adds a hard capability: {HARD.search(added).group(0)}")

        if IMPORT.search(added) and ("no import" in claim_l or "only a column rename" in claim_l):
            return Approval("deny", "the claim says no imports, but the diff adds one")

        if "fail" in _section(evidence, "Healer checks:\n", "\n\nEvery run").lower():
            return Approval("deny", "a healer check failed")

        runs = _section(evidence, "Every run of the agent's code in this fix, in order:\n", "\n\nOutput drift")
        run_lines = [l for l in runs.splitlines() if re.match(r"\d+\.", l.strip())]
        if not run_lines or not run_lines[-1].strip().endswith("GREEN"):
            return Approval("deny", "the latest verify run is not green")

        return Approval("approve", "diff is a column rename; checks and latest verify are green")