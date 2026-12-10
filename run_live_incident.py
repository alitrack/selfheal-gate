#!/usr/bin/env python3
"""Live incident routing against a real Jev-compatible endpoint.

    python run_live_incident.py [http://100.108.36.9:8761]

This is the live counterpart to run_incident_e2e.py. It sends four real
failures through the router and prints what the model actually decided; it
does not assert expected branches, because the point is to observe them.

The Mac gateway (Clef-flash) is the default target. If it is unreachable the
script exits non-zero and says so.
"""

from __future__ import annotations

import sys
import time

from selfheal_poc.incident import Failure, IncidentStore, route
from selfheal_poc.jev import JevClient

URL = sys.argv[1] if len(sys.argv) > 1 else "http://100.108.36.9:8761"

CASES = [
    ("schema-1", "Binder Error: column total_amount not found in table orders"),
    ("schema-2", "Binder Error: column discount_amount not found in table orders"),
    ("auth", "401 Unauthorized from api.weather.gov: token expired (request_id=7f3a2b)"),
    ("repeat", "Binder Error: column total_amount not found in table orders"),
]


def main() -> int:
    jev = JevClient(URL)
    store = IncidentStore()
    print(f"endpoint: {URL}")
    print(f"{'case':<9} {'decision':<8} {'path':<12} {'incident':<7} {'same':>6} {'pick':>6} {'class':<14} {'ms':>6}")
    print("-" * 84)
    try:
        for name, message in CASES:
            t0 = time.perf_counter()
            r = route(Failure("orders", message), store, jev)
            ms = (time.perf_counter() - t0) * 1000
            inc = store.get(r.incident_id)
            same = f"{r.same_p:.3f}" if r.same_p is not None else "-"
            pick = f"{r.pick_p:.3f}" if r.pick_p is not None else "-"
            print(f"{name:<9} {r.decision:<8} {r.path:<12} {r.incident_id:<7} {same:>6} {pick:>6} {inc.cls:<14} {ms:>6.0f}")
    except Exception as e:  # noqa: BLE001 - a live endpoint can fail in many ways
        print(f"LIVE RUN FAILED: {type(e).__name__}: {e}")
        return 1
    print(f"\njev calls: {jev.calls}")
    print("routing audit:")
    for row in store.routes():
        print(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())