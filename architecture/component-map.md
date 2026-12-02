# Component map

Line counts are of this package's `src/` (Python and TypeScript, counted with `wc -l` on 2026-12-02; tests counted
separately). Commit identifiers are from the internal repository. Status labels are defined in
[`system-diagram.md`](system-diagram.md).

## In this package [BASELINE, internal trunk `342ed83`]

| Component | Path | What it does | Built on | Code / test lines | Tests at `342ed83` |
|---|---|---|---|---|---|
| Contracts | `src/contracts/` | Typed records shared by every component; JSON Schema 2020-12 plus Python dataclasses; closed vocabularies; 125 fixtures | Standard library | 958 / 725 | 64 pass |
| Simulated system of record | `src/services/sor_erp/` | Purchase orders in SQLite; a write API and a separate read-only audit API; fault switches | Standard library | 1,377 / 1,141 | 73 run, 1 to 3 fail (ENG-01) |
| Simulated authorization server | `src/services/authz/` | Grants, narrowing, redemption by the grant's delegate only with one live token at a time (not single-use; AA-029 open), expiry, revocation, introspection, audit read | Standard library (opaque tokens) | 815 / 464 | 51 pass |
| Enforcement point | `src/services/erp_mcp/`, `src/policy/erp.cedar` | MCP server in front of the ERP: validates the token, checks the grant, asks Cedar, writes one decision per call, stamps records | Official MCP Python SDK; `cedarpy` | 2,220 / 1,816 | 96 pass |
| Coordinator agent | `src/agents/coordinator_py/` | Receives the task, obtains a narrowed grant for the worker, delegates over A2A | Official `a2a-sdk` (Python) | 524 / 1,571 | 52 run, 1 fail (ENG-06) |
| Worker agent | `src/agents/worker_ts/` | A2A server; does the work through an MCP client; fault flags for the scenarios | Official `@a2a-js/sdk`, `@modelcontextprotocol/client`, Express | 1,207 / 493 | 29 pass |
| Verifier | `src/verifier/aa_verifier/` | Collects evidence with its own credentials; evaluates typed criteria; builds the three-part report and its text rendering | Standard library | 6,754 / 8,005 | 500 pass |
| Harness | `src/harness/` | Starts the real topology, runs 17 pre-registered end-to-end scenarios and a 20-case adversarial authorization pack, compares with locked expectations | Standard library | 2,039 / 47 | 4 pass; smoke exit 0; adversarial pack exits 1 by design |
| CLI | `src/cli/` | `demo`, `tour`, `report`, `check`; a minimal Python client | Standard library | 1,076 / 441 | 31 pass |

Where the test results come from, and which were re-run for this package, is in
`docs/05_TECHNICAL_MATURITY.md` section 3.

### Inside the verifier

| Module | Role |
|---|---|
| `registry.py` | The requester registers a `TaskIntent`; immutable; stores its canonical sha256 |
| `sources.py`, `http_source.py` | Source interfaces and the HTTP readers for the ERP audit API, grants, decisions and MCP exchange records |
| `collect.py` | The only caller of a source: timeouts, shape and size limits, quarantine of unreadable records, an `EvidenceItem` for every read |
| `grants.py`, `decisions.py`, `observations.py`, `a2a_observer.py` | The verifier's own reads of grants, the decision log, exchange records and the A2A task |
| `outcome.py` | Per-criterion evaluation with a fixed precedence |
| `authorization.py` | The authorization section and the join between writes and allowed decisions |
| `protocol.py` | Protocol checks, the conclusion rule, the claim comparison. The weakest of the three conclusions per review round 4 |
| `engine.py`, `context.py`, `cli.py` | The orchestration of one verification, the task window, and the command-line entry point |
| `report.py`, `render.py`, `limits.py`, `reason_codes.py` | The only constructor of a report; text rendering; fixed limit statements; the reason vocabulary |
| `jsonlimits.py`, `compare.py` | Size and depth limits on every external JSON value; typed equality with no coercion |

`src/verifier/README.md` documents each rule and the review finding that led to it.

## Not in this package

| Component | Status | Internal location | What it adds | Why it is not here |
|---|---|---|---|---|
| Control plane | **[UNMERGED]** | branch `cp/m1-integrity`, head `16b6918` | Task and agent registry, sealed run artifacts, a pinned trusted stack, release gate conditions G0 to G8, declared (not authenticated) human approval | Awaiting a founder merge decision; one Medium finding (RR-10) still open after a partial fix; did not start from a fresh clone until a fix that is reviewed but not integrated (CP-T42, `93ecf548`) |
| External agent assurance | **[UNMERGED]** | `ea/readiness`, head `1451094` | Black-box verification of an external coding agent against Gitea, and of a second system of record (EspoCRM) | Two open P0 defects in its own code (EA-T26 attribution, EA-T38 credential handling); its labs ran in containers that no longer exist, so its results cannot be re-run today |
| Authorization regression suite | **[UNMERGED]** | `rc/aa055-reconciliation`, head `3979c22` | 45 pre-registered cases; the source of the "22 false acceptances in 12 documented-limit cases" figure | Sits on top of the external-agent line |
| Report wording fix | **[UNMERGED]** | `rc/02-limit-texts`, `e1c3ac50` | Partly corrects limit texts that overstate what the decision log was checked against | Reviewed: the overstatement survives in two other texts; five Medium follow-ups open |
| Interface (Design Lab) | **[UNMERGED]**, separate repository | head `3a18e6a` | React interface on synthetic data and imported run files | No live backend; two known display defects that make results look more trustworthy than they are; a separate repository |
| Evidence integrity | **[RESEARCH]** | a research branch | Signed checkpoints and a task manifest (Node) | Research code, not reviewed for product use |
| External agent workflow system as a workload source | **[RESEARCH]** | a research branch | Lab runs that take workloads from an external agent workflow system | Research code; two open P0 findings in the lab itself |
| Mission-control and lab initiative, coordination benchmark, vendor evaluation | Closed or parked studies | `mc/*`, `gc/*`, `research/*` | Not on the product path | Not needed to understand the product |
| Read-only JSON API | **[PROPOSED]** | tickets INT-01 to INT-03 | A listener with no write route, separate origin | No code |
| Authenticated mandates and approvals | **[PROPOSED]** | CP-T02, GOV-01 | Replaces typed, declared names | No code |
| Verification windows (pending, recheck, deadline) | **[PROPOSED]** | VER-03 | Time semantics as a feature | No code |
| Monitoring and analytics (agent performance and reliability) | **[PROPOSED]** | EXP-01, EXP-02 | Aggregates over reports | No code, and waits for evidence of demand. Agent discovery is an idea with no internal record |
| Multi-tenant operation | **[PROPOSED]** | OPS-01 | Isolation, retention, alerting | No code; there is no customer |

Structural fact, recorded as tested in the internal state inventory of 2026-12-02: **no branch changed `verifier/`,
`services/`, `contracts/`, `policy/` or `agents/` after `342ed83`.** While building this package that was re-checked
for the foundation branch only (`git diff 342ed83 27d9889` over those paths is empty); for the other lines it is taken
from the inventory. Everything built since the trunk is additive packages on other lines, so the code under `src/` is
the current version of those components, apart from fixes that are still on branches (listed in `docs/05`).
