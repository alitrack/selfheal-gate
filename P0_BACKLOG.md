# P0 backlog — selfheal-gate

> Companion to `BASELINE.md` and `tests/test_p0_regressions.py`.
> Each row names the finding, the test that encodes the target behaviour, the
> smallest change that can satisfy it, and the acceptance condition. No row
> requires production data or credentials.

## How to use this ledger

1. Pick one batch. Run `python -m pytest -q`: after the second review remediation
   the baseline is **73 passed, 0 xfailed** (Phase 0 was 26/20).
2. Implement the smallest fix. The batch's tests must flip from `xfail` to
   `XPASS`.
3. Remove the corresponding `xfail` markers in the same commit. `strict=True`
   makes a forgotten marker fail CI.
4. Keep the 26 pre-existing tests green; run both E2E scripts.

## Batches

### Batch 1 — evidence layer (E-01/E-02/E-03/E-04, W-01)

**Status: done on `feat/p0-regressions`.** `evidence.py` adds the structured
bundle; the orchestrator computes the checks and adds business assertions over
`out.duckdb`; the three E tests pass without markers (29 passed, 17 xfailed).

| ID | Current | Target | Test | Minimal fix |
|---|---|---|---|---|
| E-02/E-04 | `build_evidence()` returns display text; no digest, no version | Structured bundle: `incident_id`, `candidate_digest`, `baseline_digest`, `input_snapshot_id`, `policy_version`, `checks[]`, `observed_artifacts[]`, `verify_runs[]`, `drift_metrics[]`, `claim`, `verifier_id` | `test_e02_evidence_is_structured_and_version_bound` | Dataclass/dict builder; hash the candidate and baseline; approver consumes fields, not regex |
| E-01 | 2 of 4 checks are literal `True` | Every check computed; `PASS/FAIL/NOT_RUN`; `NOT_RUN` on a required check blocks | `test_e01_merge_conflict_marker_is_denied` | Compute "only pipeline.py changed" from the diff; scan added lines for `<<<<<<<`/`=======`/`>>>>>>>` |
| E-03 | exit code 0 is the only success signal; `* 0.5` ships | Business assertion over the output (schema, row count, totals reconciliation); wrong data cannot ship | `test_e03_business_wrong_result_is_not_shipped` | Run assertions against `out.duckdb` in the sandbox; fail closed when no assertion exists |
| W-01 | `RuleApprover` returns a canned "diff is a column rename" | Approval note derived from the checks/diff; no canned claim | covered by E-01/E-03 | Build the note from the computed checks; never assert a diff shape the code did not verify |

Acceptance: a `0.5x` candidate and a conflict-marker candidate both end `deny`,
`NOT_RUN`, or `shipped=False`; a correct candidate still ships.

### Batch 2 — execution isolation (R-02)

**Status: bwrap filesystem+network done; dedicated uid/cgroup open.**
`sandbox.py` prefers `bwrap`: a minimal read-only root exposes only `/usr`,
runtime libs, the repo and the run's `/work`; network/PID/IPC/UTS namespaces,
no capabilities, private `/tmp`. `run_verify` sets `RLIMIT_AS` (6 GB default).
Strict mode requires **both** network and filesystem isolation and refuses
before any candidate process; `demo` is an explicit opt-in and records the
mode. `run_e2e.py` defaults to strict and requires `--demo`; GitHub's runner
blocks unprivileged namespaces, so CI sets `SELFHEAL_SANDBOX=none` +
`SELFHEAL_TEST_MODE=demo` and the R-02 network test skips there. A dedicated
uid and cgroup cleanup remain open.

| ID | Current | Target | Test | Minimal fix |
|---|---|---|---|---|
| R-02 network | `python -I` + rlimits only; loopback and external sockets work | No network by default (netns/container/seatbelt), allowlist explicit | `test_r02_verify_blocks_network` | Run the child in a network namespace or a container; do not rely on the candidate's code |
| R-02 memory | `RLIMIT_CPU/FSIZE/NPROC`; no `RLIMIT_AS` | Address-space cap (or cgroup) so a candidate cannot exhaust the host | `test_r02_verify_bounds_memory` | Add `RLIMIT_AS`; later replace with cgroup v2 limits if available |

Acceptance: the isolated runner refuses the connecting candidate; the memory
probe reports a finite hard limit. This is a security boundary: the test must
not be satisfied by the candidate's cooperation.

### Batch 3 — action gate and budget (G-02/G-04/B-01/B-01c/W-06)

**Status: gate-judge path done; ledger scope partial.** `Gate` reserves before
each actual judge call and settles or marks it `unknown` after; the cache key
binds `added` and `allowed_hosts`; `LLMJudge` turns malformed responses into
`GateOutage`. `Budget.charge` is gone; `reserve`/`settle`/`unknown` are the
production path for the gate judge. Jev calls and the approver are not on the
ledger yet, and multi-process writers remain open.

| ID | Current | Target | Test | Minimal fix |
|---|---|---|---|---|
| G-02 | cache key = `kind/text/context` | Key includes `added`, `allowed_hosts`, subject/resource/permission, policy and env versions | `test_g02_cache_key_binds_allowed_hosts`, `test_g02_cache_key_binds_added` | Hash a canonical action identity; invalidate on any authorization change |
| G-04 | 200 without `choices` raises `KeyError` | Every malformed/invalid response is `GateOutage`; nothing runs | `test_g04_malformed_model_response_fails_closed` | Validate the envelope (`choices[0].message.content`, JSON, verdict enum) and wrap all errors |
| B-01/B-01c | 2 calls → 1 ledger row; outage → 0 rows; re-judge can overshoot cap | One call_id per actual call; reserve → settle/release; unknown status for failures; book before the next check | `test_b01_each_judge_call_is_booked`, `test_b01_outage_is_booked`, `test_b01c_rejudge_cannot_overshoot_the_cap` | `Ledger.reserve(incident, kind, projected) -> call_id`; `settle(call_id, usd)`; `unknown(call_id)`; gate uses it per call |
| W-06 | `Budget.charge()` has no callers; `Gate` writes the ledger directly | One accounting entry point; components cannot bypass it | (covered by B-01) | Remove `charge` or route `Gate` through it; add a test that no module writes `spend` directly |

Acceptance: every gate call has one row, sums never exceed the cap under the
re-judge path, and a malformed model response cannot escape as a raw exception.

### Batch 4 — incident router (I-01/I-02/I-03/I-04/I-05/I-06)

**Status: partial — atomic storm group and pipeline-scoped aliases done.**
`mask` keeps 3-digit status/error codes and redacts secrets/emails;
`incident_fingerprint` stores merged aliases unique per `(pipeline,
fingerprint)`; `by_fingerprint` filters open statuses and `transition()` records
changes; `storm_attach` creates/reuses one bounded group, inserts the child
event and updates the counter in one transaction; candidates carry a masked
error summary; unclassifiable failures default to `unknown`. Open: multi-process
concurrent storm/alias writers, the 3-digit mask heuristic (a 3-digit row
number is kept), and the router does not yet gate the fixer on
`unknown`/`credentials`.

| ID | Current | Target | Test | Minimal fix |
|---|---|---|---|---|
| I-03 | all numbers → `<n>`; 429/404/503 share a fingerprint | Mask volatile ids only; keep HTTP status, error codes, node names | `test_i03_error_codes_are_not_masked_together`, `test_i03_different_error_code_opens_its_own_incident` | Narrow `_NUM` to run-scoped ids; add a pair list of "must merge / must not merge" |
| I-02 | `attach(..., fp)` ignores `fp` | Persist `(incident_id, fingerprint, source)` as an alias; same text hits `repeat` | `test_i02_merged_fingerprint_is_persisted` | `incident_fingerprint` table; `by_fingerprint` unions aliases |
| I-04 | candidates carry only class/status/failures | Candidate state includes a desensitised error summary, node, version, evidence ref | `test_i04_state_carries_candidate_error_text` | Store the masked failure text on the incident; include it in `_state()` |
| I-05 | storm folds unrelated failures into the newest open incident | Separate `StormIncident`; keep each failure and its own unknown root cause | `test_i05_storm_keeps_unrelated_failures_separate` | New storm group; `attach` only for same-root-cause, never for throttling |
| I-06 | unclassifiable → `code_bug` | `unknown/investigate`; no automatic code fix by default | `test_i06_unclassifiable_is_unknown` | Add the class; change the fallback; gate the fixer on the class |
| I-01/W-05 | `by_fingerprint` ignores status; no status transitions exist | Resolved incident is reopened explicitly or a new one is opened; every transition recorded | `test_i01_resolved_incident_is_reopened_or_new` | Add `transition(incident, from, to, reason)`; filter `by_fingerprint` by open statuses |

Acceptance: 429 and 404 never share an incident; a merged fingerprint repeats
without a model call; a resolved incident never absorbs a new failure silently.

### Batch 5 — shared budget (B-02/B-03)

**Status: in-process atomic reserve + file-backed reuse done; multi-process
writers/rollover open.** `Budget.reserve` holds the ledger lock across
check+insert; `run_scenario` takes an injected `Ledger`; B-03 closes and
reopens a file-backed ledger between two scenarios. DuckDB remains
single-writer, so concurrent multi-process writers and an explicit UTC-midnight
attribution test are still open.

| ID | Current | Target | Test | Minimal fix |
|---|---|---|---|---|
| B-02 | check-then-charge is not atomic | Reserve before the call; concurrent requests cannot jointly exceed the cap | `test_b02_concurrent_reservations_stay_under_the_cap` | Atomic `reserve` (DB transaction or single writer) |
| B-03 | each `run_scenario` creates an in-memory ledger | One persistent ledger across incidents/processes; UTC day rollover tested | `test_b03_two_scenarios_share_the_daily_cap` | Inject the ledger; default to a file/PostgreSQL for multi-process; single writer |

Acceptance: two scenarios cannot spend 0.08 against a 0.05 daily cap; a UTC
midnight test attributes the spend to the right day.

## Explicitly out of scope

| Finding | Why |
|---|---|
| G-03 quote-by-substring | Design trade-off: the rule proves falsifiability, not correctness. Harden evidence provenance later (E-02), don't "fix" the quote rule |
| G-06 cache hit vs streak | Semantics undefined, no observable wrong behaviour; decide when the state machine lands |
| G-01 finite rule judge | PoC boundary already documented; the real fix is the policy engine, not more regex |
| I-08 loose Jev parsing | P1; range-check probabilities and labels as part of Batch 4 if touched |
| E-05/E-06 evidence provenance / claim length | P1; the structured bundle (Batch 1) is the prerequisite |

## Fix order and merge gate

Batch 1 → 2 → 3 → 4 → 5. Each batch:

- keeps `python -m pytest -q` green with the remaining xfails;
- flips its own xfails to XPASS and removes the markers;
- keeps `run_e2e.py` and `run_incident_e2e.py` at 6/6;
- adds no production credentials, data or auto-publish path.

No Rust rewrite, no platform build-out, no multi-tenant UI in this backlog.
