"""Self-healing pipeline PoC: action gate + evidence-based approval + three-tier budget.

This is a small, runnable extraction of three mechanisms from MotherDuck's
self-healing-flights cookbook (healer_flight.py). It is deliberately
dependency-light and deterministic by default so it can run offline; the
LLM judge is an optional backend.
"""

__all__ = ["budget", "gate", "risk", "approver", "pipeline", "fixer", "orchestrator"]