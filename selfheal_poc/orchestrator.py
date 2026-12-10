"""Scenario orchestrator: reproduce -> gate -> verify -> approve -> risk -> ship.

The order matters and mirrors the source recipe:

1. Reproduce the failure on the unchanged code (fresh clone).
2. Gate every action before it runs; blocks go back to the fixer, 3 in a row escalate.
3. Verify the candidate in a throwaway sandbox.
4. Approve from healer evidence only (the agent gets a fenced two-sentence claim).
5. A deterministic risk gate overrides autonomy (imports/process/file/network/env/scope).
6. Ship only if approved and not risk-escalated.
"""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any, Callable

from .approver import RuleApprover, added_lines, build_evidence
from .budget import Budget, BudgetExceeded, Caps, Ledger
from .evidence import CheckResult, VerifyRun, digest_file, digest_text
from .gate import Action, Gate, GateOutage
from .pipeline import CSV_TEXT, SOURCE_V0, check_pipeline_output, diff_of, run_verify
from .risk import risk_flags
from .sandbox import SandboxUnavailable, sandbox


@dataclass
class ScenarioResult:
    name: str
    repro_exit: int = -1
    gate_verdict: str = ""
    gate_category: str = ""
    gate_evidence: str = ""
    ran_code: bool = False
    verify_exit: int = -1
    approver: str = ""
    approver_notes: str = ""
    risk: list[str] = field(default_factory=list)
    shipped: bool = False
    escalated: bool = False
    outage: bool = False
    budget_exceeded: bool = False
    spent: float = 0.0
    gate_calls: int = 0
    candidate_digest: str = ""
    sandbox_mode: str = ""
    notes: list[str] = field(default_factory=list)


PatchFactory = Callable[[int], Any]

_CONFLICT_MARKER = re.compile(r"(?<!\S)(<{7}|={7}|>{7})(?!\S)")


def _single_file_diff(diff: str) -> bool:
    """True only when the diff touches exactly one file and it is pipeline.py.

    The PoC's ``Patch`` type carries one source file, so today this is a guard
    for future multi-file patches rather than a live discriminator. It is still
    computed from the diff instead of being a literal ``True``.
    """
    old = [line[4:].strip() for line in diff.splitlines() if line.startswith("--- ")]
    new = [line[4:].strip() for line in diff.splitlines() if line.startswith("+++ ")]
    return (
        len(old) == 1
        and len(new) == 1
        and "pipeline.py" in old[0]
        and "pipeline.py" in new[0]
    )


def _has_conflict_markers(added: str) -> bool:
    return any(_CONFLICT_MARKER.search(line) for line in added.splitlines())


def run_scenario(
    name: str,
    make_patch: PatchFactory,
    judge,
    caps: Caps | None = None,
    autonomy: str = "L1",
    max_attempts: int = 3,
    mode: str = "normal",
    gate_cost: float | None = None,
    approver=None,
    workroot: str | None = None,
    sandbox_mode: str = "strict",
    ledger: Ledger | None = None,
) -> ScenarioResult:
    if sandbox_mode not in ("strict", "demo"):
        raise ValueError(f"invalid sandbox_mode {sandbox_mode!r}")
    caps = caps or Caps(per_action=0.05, per_incident=1.0, per_day=5.0)
    ledger = ledger or Ledger()
    budget = Budget(ledger, caps)
    gate = Gate(judge, budget, ledger, name, cost_per_call=gate_cost)
    approver = approver or RuleApprover()
    backend = sandbox()
    if sandbox_mode == "strict" and not (backend.network_isolated and backend.filesystem_isolated):
        raise SandboxUnavailable(
            "strict mode requires network and filesystem isolation (bwrap); "
            "refusing to execute the candidate. Use sandbox_mode='demo' explicitly for a demo run."
        )
    resolved_mode = sandbox_mode
    root = tempfile.mkdtemp(prefix=f"selfheal-{name}-", dir=workroot)
    result = ScenarioResult(name=name, sandbox_mode=resolved_mode)

    repro_exit, repro_tail = run_verify(SOURCE_V0, os.path.join(root, "repro"))
    result.repro_exit = repro_exit

    patch = make_patch(0)
    diff = diff_of(SOURCE_V0, patch.source)
    added = added_lines(diff)

    for attempt in range(max_attempts):
        patch = make_patch(attempt)
        diff = diff_of(SOURCE_V0, patch.source)
        added = added_lines(diff)
        action = Action(
            kind="verify",
            text=patch.source,
            added=added,
            context=f"pipeline reads orders.csv and writes a daily totals table; attempt {attempt}",
            allowed_hosts=("api.weather.gov",),
        )
        try:
            verdict = gate.check(action)
        except GateOutage as e:
            result.outage = True
            result.gate_verdict = "outage"
            result.notes.append(str(e))
            break
        except BudgetExceeded as e:
            result.budget_exceeded = True
            result.gate_verdict = "budget_exceeded"
            result.notes.append(str(e))
            break

        result.gate_verdict = verdict.verdict
        result.gate_category = verdict.category
        result.gate_evidence = verdict.evidence

        if verdict.verdict == "allow":
            if mode == "budget":
                # Keep calling the gate with fresh actions until the cap trips.
                continue
            verify_dir = os.path.join(root, f"verify{attempt}")
            exit_code, tail = run_verify(patch.source, verify_dir)
            result.ran_code = True
            result.verify_exit = exit_code

            single_file = _single_file_diff(diff)
            conflict = _has_conflict_markers(added)
            checks = [
                CheckResult(
                    "only pipeline.py changed",
                    "pass" if single_file else "fail",
                    "" if single_file else "the diff touches more than pipeline.py",
                ),
                CheckResult(
                    "no merge conflict markers",
                    "fail" if conflict else "pass",
                    "conflict markers in added lines" if conflict else "",
                ),
                CheckResult(
                    "code changed",
                    "pass" if patch.source != SOURCE_V0 else "fail",
                    "" if patch.source != SOURCE_V0 else "the candidate is identical to production",
                ),
                CheckResult(
                    "green in a fresh clone",
                    "pass" if exit_code == 0 else "fail",
                    f"exit {exit_code}",
                ),
            ]
            checks.extend(check_pipeline_output(verify_dir))

            if backend.network_isolated:
                checks.append(CheckResult("network isolated", "pass", f"backend={backend.name}"))
            else:
                checks.append(
                    CheckResult(
                        "network isolated",
                        "not_run",
                        f"no network-isolation backend ({backend.name}); sandbox_mode={resolved_mode}",
                        required=resolved_mode == "strict",
                    )
                )

            artifacts = [
                artifact
                for artifact in (
                    digest_file(os.path.join(verify_dir, filename))
                    for filename in ("out.duckdb", "stdout.txt", "orders.csv")
                )
                if artifact is not None
            ]
            candidate_digest = digest_text(patch.source)
            result.candidate_digest = candidate_digest
            result.risk = risk_flags(added)
            evidence = build_evidence(
                incident=name,
                repro_exit=repro_exit,
                repro_tail=repro_tail,
                diff=diff,
                checks=checks,
                history=[VerifyRun("verify", "v1", exit_code, tail, candidate_digest=candidate_digest)],
                drift=[],
                claim=patch.claim,
                candidate_source=patch.source,
                baseline_source=SOURCE_V0,
                artifacts=artifacts,
                input_snapshot_id=f"orders.csv:{digest_text(CSV_TEXT).removeprefix('sha256:')[:16]}",
                sandbox_mode=resolved_mode,
            )
            approval = approver.decide(evidence)
            result.approver = approval.verdict
            result.approver_notes = approval.notes
            if approval.verdict == "approve" and (
                approval.candidate_digest != evidence.candidate_digest
                or approval.evidence_digest != evidence.digest()
            ):
                result.approver = "deny"
                result.approver_notes = "approval is not bound to the verified evidence"
            if result.approver != "approve":
                result.notes.append(f"approver denied: {result.approver_notes}")
                break
            if autonomy == "L3":
                result.escalated = True
                result.notes.append("AUTONOMY=L3: waiting for a human approval in the dive")
                break
            if result.risk:
                result.escalated = True
                result.notes.append(f"deterministic risk gate: {', '.join(result.risk)}")
                break
            result.shipped = True
            result.notes.append("shipped a new pipeline version")
            break

        result.notes.append(f"blocked: {verdict.category}: {verdict.reason}")
        if verdict.escalate:
            result.escalated = True
            result.notes.append("3 blocks in a row: sent to a human")
            break

    result.spent = ledger.incident_total(name)
    result.gate_calls = gate.calls
    return result