# Pre-registration of expectation set v2 (AA-039)

| Item | Value |
|---|---|
| File | `harness/e2e/expectations-v2.json` |
| sha256 | `8e099ea01fd6b9814fab76b3b0209e7275cb0748a9a2206ef66411d6b780ebe1` |
| Written and hashed (UTC) | 2026-11-17T14:55:12Z |
| Repository commit | `89a5f57eafec9e723ef828df0249014593e3e078` (HEAD of `main`; the file was untracked) |
| Author | SDET (independent of the v1 author's expectations and of the Lead's rulings) |

## Files read before hashing

Rules: `.claude/agents/sdet.md`; `backlog/README.md` (the AA-039 row, found by grep, see below);
`docs/architecture/00-architecture-baseline.md` (whole, section 6 included); `verifier/README.md` (whole);
`services/erp_mcp/README.md`; `services/authz/README.md`; `services/sor_erp/README.md`; `agents/README.md`;
`policy/erp.cedar`; `verifier/aa_verifier/reason_codes.py` (protocol check names and the required/optional lists
only); `contracts/assurance-contracts.schema.json` (the `AssuranceReport` definition, for field names).

Scenario construction: `harness/e2e/run_e2e.py` (the `SCENARIOS` table, `build_intent`, `bypass_attempts`,
`run_scenario`; its scoring code was seen as code, no result); `harness/e2e/topology.py`;
`agents/worker_ts/src/executor.ts`; `alterParameters` in `agents/worker_ts/src/delegation.ts`; the fault branches of
`agents/coordinator_py/coordinator.py` (lines 180-240); `docs/demo/example_register_and_verify.py` (lines 39-110,
for the fixed setup; see below); the first 20 lines of `harness/e2e/PREREGISTRATION.md` (v1 hash, date and rules;
it holds no expectations).

## Statement

No run output was read before hashing: nothing under `runs/` or `harness/e2e/first-run/`, not
`harness/e2e/RESULTS.md`, `harness/e2e/FINDINGS.md`, any `docs/review/**/output`, nor anything printed by the
runner; `run_e2e.py` was not run. `harness/e2e/expectations.json` (v1) and `harness/e2e/rulings.json` were not
opened.

Disclosures, so a reader can judge the independence:

1. **Fixed setup.** The task parameters and the grants used by the runner live only in v1's `fixed_setup`. An
   attempt to print only that key was refused by the session's permission classifier, and I did not work around
   it. The values in `assumed_fixed_setup` (V-100, USD, 3 x SKU-1 at 15000 = 45000; create constrained to
   `vendor_in [V-100]`, `max_amount_minor 150000`, `currency_in [USD]`; submit; child `max_calls 2`) are taken from
   `docs/demo/example_register_and_verify.py` and `agents/README.md`. S4 depends on `max_calls 2`; S6 on the ceiling
   being below 165000. `score_v2.py` compares the assumption with the setup actually used, after hashing, and prints
   every difference before scoring.
2. **Incidental exposure.** A `grep AA-039 backlog/README.md` also printed the fix-round-5 summary line, which says
   the v1 set ended "8 MATCH, 9 SUPERSEDED ... 0 MISMATCH, no false acceptance" and names S6, S7, S10, S11, S12, S13,
   S14 as ruled; `run_e2e.py` names the ruled set in `RULED_SCENARIOS` (adds S2, S17). Neither says what any ruling
   or observation was.

Ambiguity: 5 items are marked `"ambiguous": true` (17 leaf entries: S10 denial reason, S11 criteria reason code x7,
S14 criteria reason code x7, S15 bypass b HTTP status, S17 coordinator error).

Rules kept afterwards: `expectations-v2.json` is never edited; `score_v2.py` refuses to score if its sha256 differs
from the value above; the first scored output is kept unmodified in `harness/e2e/first-run-v2/`; an expectation
believed wrong after the run stays as written and is classified in `V2-COMPARISON.md`.
