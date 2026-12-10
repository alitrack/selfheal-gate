#!/usr/bin/env python3
"""Run the incident-router scenarios and print a pass/fail matrix.

    python run_incident_e2e.py
    python run_incident_e2e.py --jev-url http://100.108.36.9:8761

The deterministic scenarios use ScriptedJev; the optional --jev-url smoke
calls a real Jev-compatible endpoint (the Mac decision gateway) and prints the
parsed answer, or says it is unreachable.
"""

from __future__ import annotations

import json
import os
import sys

from selfheal_poc.incident import Failure, IncidentStore, mask, route
from selfheal_poc.jev import JevClient, ScriptedJev, ScriptedLLM

HERE = os.path.dirname(os.path.abspath(__file__))


def _classify(label: str = "code_bug", conf: float = 0.95) -> dict:
    return {"answers": {"class": {"choice": label, "confidence": conf, "probabilities": [{"value": label, "probability": conf}]}}}


def _route(same: float, pick: str, conf: float) -> dict:
    return {
        "answers": {
            "same": same,
            "pick": {"choice": pick, "confidence": conf, "probabilities": [{"value": pick, "probability": conf}]},
        }
    }


SCHEMA_ERROR = "Binder Error: column total_amount not found in table orders"
SCHEMA_ERROR_2 = "Binder Error: column discount_amount not found in table orders"
AUTH_ERROR = "401 Unauthorized from api.weather.gov: token expired (request_id=7f3a2b)"


def _case_same():
    store = IncidentStore()
    jev = ScriptedJev([_classify(), _route(0.92, "inc-1", 0.90)])
    a = route(Failure("orders", SCHEMA_ERROR), store, jev)
    b = route(Failure("orders", SCHEMA_ERROR_2), store, jev)
    ok = a.decision == "new" and b.decision == "attach" and b.path == "jev_attach" and store.get("inc-1").failures == 2
    return "same-root", ok, [a, b], jev.calls, "second failure attaches to inc-1"


def _case_new():
    store = IncidentStore()
    jev = ScriptedJev([_classify(), _route(0.05, "new_incident", 0.97), _classify("credentials", 0.96)])
    a = route(Failure("orders", SCHEMA_ERROR), store, jev)
    b = route(Failure("orders", AUTH_ERROR), store, jev)
    ok = b.decision == "new" and b.path == "jev_new" and store.get(b.incident_id).cls == "credentials"
    return "new-root", ok, [a, b], jev.calls, "clear no opens a credentials incident"


def _case_unsure():
    store = IncidentStore()
    llm = ScriptedLLM(classify="code_bug", route="new_incident")
    jev = ScriptedJev([_classify(), _route(0.55, "inc-1", 0.60), _classify()])
    a = route(Failure("orders", SCHEMA_ERROR), store, jev)
    b = route(Failure("orders", "ValueError: could not parse row 42"), store, jev, llm=llm)
    ok = b.decision == "new" and b.path == "llm_new" and llm.calls == 1
    return "unsure", ok, [a, b], jev.calls, "middle band goes to the LLM, then a new incident"


def _case_storm():
    store = IncidentStore()
    jev = ScriptedJev([])
    for i in range(5):
        store.open("orders", "code_bug", f"fp{i:02d}")
    r = route(Failure("orders", "KeyError: 'region'"), store, jev)
    storm = store.get(r.incident_id)
    ok = (
        r.path == "storm"
        and r.decision == "new"
        and jev.calls == 0
        and storm.storm
        and storm.failures == 1
        and store.storm_event_count(r.incident_id) == 1
        and store.count_open("orders") == 6
    )
    return "storm", ok, [r], jev.calls, "6th distinct failure opens one bounded storm group"


def _case_repeat():
    store = IncidentStore()
    jev = ScriptedJev([_classify()])
    a = route(Failure("orders", "ValueError: bad row 42"), store, jev)
    b = route(Failure("orders", "ValueError: bad row 99"), store, jev)
    ok = b.path == "repeat" and b.incident_id == a.incident_id and jev.calls == 1
    return "repeat", ok, [a, b], jev.calls, "masked numbers make the second failure a repeat"


def _case_jev_error():
    store = IncidentStore()
    jev = ScriptedJev([_classify()])  # the routing call will raise
    a = route(Failure("orders", SCHEMA_ERROR), store, jev)
    b = route(Failure("orders", SCHEMA_ERROR_2), store, jev)
    ok = b.decision == "new" and b.path == "jev_error"
    return "jev-error", ok, [a, b], jev.calls, "a failed Jev call opens a new incident, never hides it"


def main() -> int:
    cases = [_case_same, _case_new, _case_unsure, _case_storm, _case_repeat, _case_jev_error]
    rows = []
    all_ok = True
    print(f"{'scenario':<10} {'decision':<8} {'path':<12} {'incident':<7} {'same':>5} {'pick':>5} {'jev':>4}  ok  note")
    print("-" * 100)
    for fn in cases:
        name, ok, results, calls, note = fn()
        all_ok &= ok
        last = results[-1]
        same = f"{last.same_p:.2f}" if last.same_p is not None else "-"
        pick = f"{last.pick_p:.2f}" if last.pick_p is not None else "-"
        print(f"{name:<10} {last.decision:<8} {last.path:<12} {last.incident_id:<7} {same:>5} {pick:>5} {calls:>4}  {'PASS' if ok else 'FAIL'}  {note}")
        rows.append(
            {
                "scenario": name,
                "ok": ok,
                "decision": last.decision,
                "path": last.path,
                "incident": last.incident_id,
                "same_p": last.same_p,
                "pick_p": last.pick_p,
                "jev_calls": calls,
                "note": note,
            }
        )

    outdir = os.path.join(HERE, "evidence")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "incident_results.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=2)
    print(f"\nresults -> {os.path.join(outdir, 'incident_results.json')}")

    if "--jev-url" in sys.argv:
        url = sys.argv[sys.argv.index("--jev-url") + 1]
        jev = JevClient(url)
        try:
            ans = jev.ask(
                SCHEMA_ERROR,
                {
                    "class": {
                        "type": "choice",
                        "instructions": "Which class best describes this data pipeline failure?",
                        "criteria": {
                            "code_bug": "A bug or schema drift.",
                            "source_outage": "The upstream source is down.",
                            "credentials": "A credential or permission problem.",
                        },
                    }
                },
            )
            label, conf = ans.choice("class")
            print(f"real Jev smoke: {url} -> class={label!r} confidence={conf}")
        except Exception as e:  # noqa: BLE001 - smoke test must not crash the matrix
            print(f"real Jev smoke skipped: {url} unreachable ({type(e).__name__}: {e})")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())