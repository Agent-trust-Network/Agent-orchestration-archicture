# 3. Implemented capabilities

Source for the status of each row: the internal state inventory of 2026-12-02 (foundation branch `27d9889`,
`docs/engineering/CURRENT_STATE.md`, not included verbatim; see `10_SOURCE_PROVENANCE.md`), checked against the code
in `src/` and against the runs made for this package. "Reproduced here" means run from a fresh copy of this package
on 2026-12-02; details in `05_TECHNICAL_MATURITY.md`.

## A. On the reviewed baseline (internal trunk `342ed83`), in `src/`

| Capability | Where | Evidence | Known limits |
|---|---|---|---|
| Typed contracts: task intent, criteria, grants, decisions, evidence items, observations, the report; closed vocabularies; JSON Schema and Python dataclasses that must agree | `src/contracts/` | 64 tests pass, reproduced here | Two review-1 attacks on the contract package still succeed (the reviewer of this package re-ran them): `validate` and `from_dict` disagree on 7 paths, and deep input raises `RecursionError` in `validate` and `canonical_json`. AA-029 and AA-031 open. Schema tightening tickets open (AA-016, AA-017); no schema for run files (INT-14) |
| Simulated system of record with a separate read-only audit path, idempotency, input validation at both doors | `src/services/sor_erp/` | 73 tests; **3 fail here** (ENG-01) | A simulator. The listener's backlog of 5 overflows under 20 or more simultaneous connections; one-line fix exists on a branch |
| Delegated authority: grants, narrowing on every dimension, redemption by the delegate only (one live token at a time, not single-use), expiry, revocation with cascade, call budget, introspection | `src/services/authz/` | 51 tests pass, reproduced here | A simulator shaped like OAuth token exchange. Not a real identity provider. Human approval is a principal of kind `human`, not an authenticated person |
| Enforcement at the system's own door: token validation, grant check, Cedar policy, one decision per call, record stamping; the ERP's direct write API runs the same checks | `src/services/erp_mcp/`, `src/policy/erp.cedar` | 96 tests pass at `342ed83` per internal record; not completed for this package (`05` section 3) | Cedar binding is third-party with an open advisory on the bundled engine (ADR-010 conditions) |
| Cross-SDK, cross-language A2A 1.0 delegation where no credential travels in a message | `src/agents/` | Worker 29 pass, reproduced here; coordinator 52 run, 1 fail (ENG-06) per internal record | Scripted agents. One trust domain |
| Outcome verification: each typed criterion evaluated only on complete, grant-bound, in-window records the verifier read itself; an unreadable record is quarantined and judged by itself | `src/verifier/aa_verifier/outcome.py`, `collect.py` | 500 tests at `342ed83`; five adversarial review rounds with scripts in `src/docs/review/`, the last of which examined commit `e2eb83d`; later changes are unreviewed (`05` section 7) | Says "the record shows the stated criterion", never "the work is correct" |
| Authorization conclusion: every allow re-evaluated against the grant; writes joined to allowed decisions; cross-checks against the authorization server's counted calls and redemptions | `src/verifier/aa_verifier/authorization.py` | Adversarial pack: all 12 should-catch cases caught | **Partial.** Rests on the enforcement point's own log. Documented-limit cases give false `within_authority` (C4, L3 on this baseline). One limit text overstates what was checked (RC-02). Everything after review round 5, including these cross-checks (AA-057/058), was never independently reviewed |
| Protocol conclusion: A2A task lifecycle observed by the verifier on the worker; MCP exchange records matched to decisions | `src/verifier/aa_verifier/protocol.py`, `a2a_observer.py` | Part of the 500 | The weakest of the three conclusions (review round 4). Every A2A fact is the worker's own answer to the verifier |
| The agent's claim shown as a claim and compared, never used as evidence | `src/verifier/aa_verifier/render.py`, `protocol.py` | `test_report_render.py::test_claim_line_says_it_is_not_evidence` | |
| Missing or partial evidence never becomes a pass or a fail | `collect.py`, `outcome.py` | `test_false_acceptance.py`, demo scenario `evidence-down` (output in `examples/reports/`) | |
| End-to-end scenarios on the real components with expectations committed before the first scored run | `src/harness/e2e/` | 17 scenarios; first run 16 match, 1 pre-registered miss, no false acceptance (`RESULTS.md`); the 4-test wrapper passes here | The kept first-run outputs are not in this package (see provenance) |
| Adversarial authorization pack: 20 out-of-grant write cases with hash-locked expectations | `src/harness/adversarial/` | Reproduced here: exits 1 by design; same recorded state as the internal record | Includes the documented false acceptances |
| Demo CLI and a minimal Python client | `src/cli/` | 31 tests pass, reproduced here; `demo` run for four scenarios | A demo surface, not an SDK |

## B. On unmerged branches (not in this package)

Reported from the internal records. **None of this was re-run for this package.**

| Capability | Branch and commit | Internal evidence | Open items |
|---|---|---|---|
| Control plane: registry, sealed artifacts, pinned trusted stack, release gate G0 to G8, promotion and rollback | `cp/m1-integrity` `16b6918` | Four review rounds by separate AI sessions; every High reported closed. With the dependency-pin fix (`93ecf548`): 88 tests run, 0 fail, 7 skipped | RR-10 (a finished-but-wrong run can pass under a new workflow version) open after a partial fix; RR-11 (the control plane's OS user can rewrite the event chain); approvals are typed names; merge decision pending |
| External-agent verification against Gitea; second system of record (EspoCRM) | `ea/readiness` `1451094` | 66 unit tests pass at `3979c22`; lab runs recorded | **EA-T26** (P0): false `outside_authority` on an earlier task after a later write by the same account. **EA-T38** (P0): a snapshot step sends verifier credentials to an endpoint chosen by untrusted input. Labs no longer exist |
| 45-case authorization regression | `rc/aa055-reconciliation` `3979c22` | 0 false acceptances on cases the design should catch; 22 false acceptances across 12 documented-limit cases | Not re-run in the last internal pass either |
| Interface prototype | separate repository, `3a18e6a` | 681 unit and 452 browser tests reported by that workstream; not re-run | No real data; success styling on values that are not `verified`; a broken event chain does not withdraw conclusions from the screen |

## C. Research prototypes (not in this package)

| Capability | Internal evidence | Why it is research |
|---|---|---|
| Signed checkpoints and task manifest | 134 of 134 harness cases reported by its own workstream after six review rounds by AI sessions; the internal state inventory still records the earlier figure (120 cases, four reviews). The workstream's closure record, which is outside the repository and was not checked for this package, reports no High or Medium finding open and a number of Low ones. Not re-run | Key custody, revocation model and relying-party state are undecided; does not cover authorization evidence |
| A lab using an external agent workflow system as a workload source | Three separate result sets that are not combined | The lab's own oracle could be influenced by the code under test; fix reviewed as insufficient |

## D. Not started

Read-only API. Run-file schemas in the contract package. Verification windows. Authenticated mandates and approvals.
An SDK for external use. Multi-tenant operation. CI that has actually run. Secret, dependency or licence scanning.
Any deployment.
