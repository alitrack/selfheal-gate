"""Jev client and deterministic stand-ins.

The wire shape follows TypeSafe's ``POST /v1/systemone`` contract, which the
Mac decision gateway (:8761) mirrors:

    {"model": "jev-latest",
     "state": "...",
     "questions": {
        "same": {"type": "noul", "instructions": "..."},
        "pick": {"type": "choice", "instructions": "...",
                 "criteria": [{"label": "inc-1", "description": "..."}]}}}

    -> {"answers": {"same": 0.92,
                    "pick": {"choice": "inc-1", "confidence": 0.9,
                             "probabilities": [...]}}}

The PoC uses a two-question request (noul + choice) exactly like the source
recipe. ``ScriptedJev`` lets the deterministic tests exercise every branch
without a model; ``JevClient`` is the real thing.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass
class JevAnswer:
    raw: dict

    def prob(self, qid: str) -> float | None:
        ans = self.raw.get("answers", {}).get(qid)
        if ans is None:
            return None
        if isinstance(ans, (int, float)):
            return float(ans)
        if isinstance(ans, dict):
            for key in ("probability", "result", "p", "confidence", "noul"):
                if key in ans and isinstance(ans[key], (int, float)):
                    return float(ans[key])
        return None

    def choice(self, qid: str) -> tuple[str | None, float | None]:
        ans = self.raw.get("answers", {}).get(qid)
        if isinstance(ans, str):
            return ans, 1.0
        if isinstance(ans, dict):
            label = ans.get("choice") or ans.get("value") or ans.get("label")
            conf = ans.get("confidence")
            if conf is None:
                probs = ans.get("probabilities") or []
                for p in probs:
                    if p.get("value") == label or p.get("label") == label:
                        conf = p.get("probability")
                        break
            return (str(label) if label is not None else None), (float(conf) if isinstance(conf, (int, float)) else None)
        return None, None


def _normalize_questions(questions: dict) -> dict:
    """Accept criteria as a map (Clef gateway) or as [{'label','description'}].

    TypeSafe documents the list-of-struct form; the Mac decision gateway
    (Clef-flash) expects a map. Normalising here keeps callers simple.
    """
    out = {}
    for qid, question in questions.items():
        q = dict(question)
        criteria = q.get("criteria")
        if isinstance(criteria, list) and all(isinstance(x, dict) and "label" in x for x in criteria):
            q["criteria"] = {str(x["label"]): x.get("description", "") for x in criteria}
        out[qid] = q
    return out


class JevClient:
    def __init__(self, base_url: str, model: str = "jev-latest", timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.calls = 0

    def ask(self, state: str, questions: dict) -> JevAnswer:
        body = json.dumps(
            {"model": self.model, "state": state, "questions": _normalize_questions(questions)}
        ).encode()
        req = urllib.request.Request(
            f"{self.base_url}/v1/systemone",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                payload = json.loads(r.read().decode())
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            raise RuntimeError(f"jev call failed: {type(e).__name__}: {e}") from e
        self.calls += 1
        return JevAnswer(payload)


class ScriptedJev:
    """Pop a canned answer per call. An empty script makes any call a failure."""

    def __init__(self, answers: list[dict]):
        self.answers = list(answers)
        self.calls = 0
        self.states: list[str] = []
        self.questions: list[dict] = []

    def ask(self, state: str, questions: dict) -> JevAnswer:
        self.calls += 1
        self.states.append(state)
        self.questions.append(questions)
        if not self.answers:
            raise RuntimeError("scripted jev has no answer left")
        return JevAnswer(self.answers.pop(0))


class ScriptedLLM:
    """Deterministic stand-in for the fallback classifier/router."""

    def __init__(self, classify: str = "code_bug", route: str = "new_incident"):
        self.classify_answer = classify
        self.route_answer = route
        self.calls = 0

    def classify(self, masked: str) -> str:
        self.calls += 1
        return self.classify_answer

    def route(self, masked: str, candidates: list) -> str:
        self.calls += 1
        return self.route_answer