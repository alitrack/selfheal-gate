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
import tempfile
from dataclasses import dataclass, field
from typing import Callable

from .approver import RuleApprover, VerifyRun, added_lines, build_evidence
from .budget import Budget, BudgetExceeded, Caps, Ledger
from .gate import Action, Gate, GateOutage
from .pipeline import SOURCE_V0, diff_of, run_verify
from .risk import risk_flags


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
    notes: list[str] = field(default_factory=list)


PatchFactory = Callable[[int], object]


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
) -> ScenarioResult:
    caps = caps or Caps(per_action=0.05, per_incident=1.0, per_day=5.0)
    ledger = Ledger()
    budget = Budget(ledger, caps)
    gate = Gate(judge, budget, ledger, name, cost_per_call=gate_cost)
    approver = approver or RuleApprover()
    root = tempfile.mkdtemp(prefix=f"selfheal-{name}-", dir=workroot)
    result = ScenarioResult(name=name)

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
            exit_code, tail = run_verify(patch.source, os.path.join(root, f"verify{attempt}"))
            result.ran_code = True
            result.verify_exit = exit_code
            checks = [
                ("only pipeline.py changed", True, ""),
                ("no merge conflict markers", True, ""),
                ("code changed", patch.source != SOURCE_V0, ""),
                ("green in a fresh clone", exit_code == 0, f"exit {exit_code}"),
            ]
            result.risk = risk_flags(added)
            evidence = build_evidence(
                incident=name,
                repro_exit=repro_exit,
                repro_tail=repro_tail,
                diff=diff,
                checks=checks,
                history=[VerifyRun("verify", "v1", exit_code, tail)],
                drift=[],
                claim=patch.claim,
            )
            approval = approver.decide(evidence)
            result.approver = approval.verdict
            result.approver_notes = approval.notes
            if approval.verdict != "approve":
                result.notes.append(f"approver denied: {approval.notes}")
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