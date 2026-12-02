# 5. Technical maturity

Two views: a summary for a prospective engineering partner, then an appendix with sources and ticket identifiers.
Labels on facts: **[run here]** run from a fresh copy of this package on 2026-12-02; **[internal record]** taken from
the internal repository's records at the commit named and not re-run; **[inferred]** reasoning, not a measurement.

---

## Part 1. Summary

**What this is.** A local research-grade prototype with unusually heavy adversarial testing for its age, and no
production engineering. One founder, AI coding agents, no deployment, no users.

**What is solid.**

- The M1 slice works end to end on a laptop, from lock files, and you can run it from this package.
- The verifier's logic went through five rounds of adversarial review with the attack scripts kept, and the fixes
  have tests named for the findings. The fixes made after the fifth round have not themselves been reviewed. About 8,000 lines of tests sit against about 6,750 lines of verifier
  code.
- The project's habit of committing expectations before a scored run, and reporting the misses, is real and visible
  in `src/harness/`.
- The dependency set is small, pinned and reviewed.
- The limits are written down. The report itself prints what it does not show.

**What is weak.**

- **The authorization conclusion can be wrong in known ways.** It rests on the enforcement point's own log. The
  demo's own output contains a limit sentence that overstates what was checked. A partial fix exists on a branch;
  its review found the same overstatement surviving in two other texts, and five Medium follow-ups are open.
- **Task attribution under a shared credential is unsolved** on the line that deals with real systems, and no code
  for a fix exists anywhere.
- **The baseline is red.** Two suites fail on the trunk. Neither failure is in product logic (one is a simulator
  listener setting, one is a wall-clock limit), but nothing merges cleanly until they are settled.
- **Nothing is integrated.** The trunk is from 2026-11-17. The control plane, the external-agent verifiers, the
  regression suite and the interface are on separate lines that have never run together.
- **The quality gates are not controls yet**, CI has never run, and there is no scanning of any kind.
- **No human review.** Every review was an AI session.
- **No evidence of demand.**

**Deployment readiness: none.** There is no service to deploy, no authentication on approvals, no tenant model, no
operations. The prototype binds to loopback by design and one of its dependencies was accepted for loopback use only.

**How far from a first production-oriented version.** [inferred] The path the internal roadmap describes is: make the
trunk trustworthy (green baseline, working gates, CI), land the report-wording and authorization fixes, merge the
control plane, solve attribution, rebuild the external-agent lab, then build a read-only API and put the interface on
real records. That is several months of work for a small team, and two of the steps (attribution, and authorization
evidence independent of the enforcement point) are design problems, not just implementation.

---

## Part 2. Technical appendix

### 1. Baseline and environment

| Item | Value |
|---|---|
| Source baseline | Internal trunk `342ed83f1ec84d25f3da15e4527936163763f834` ("Merge AA-057/058 verifier fixes", 2026-11-17), 35 commits |
| Engineering-system files | Foundation branch `27d98893ab98a8c22415a04192277d4c7a019f64` (2026-12-02), unmerged; product code identical to the trunk |
| Environment for "run here" | Linux x86_64 container, Python 3.13.18, uv 0.11.32, Node v24.22.3, 2026-12-02. Dependencies installed with `uv sync --frozen` and `npm ci --ignore-scripts` into a fresh copy of this package |
| Never run on | macOS for this package (the internal README says the trunk was developed on macOS arm64); Windows at all |

### 2. Demonstrated prototype capabilities [run here]

`.venv/bin/python -m cli check` exit 0. `cli demo` for `honest`, `claims-done-did-nothing`, `over-limit` and
`evidence-down`: each exit 0; outputs saved unchanged in `examples/reports/`. Each run started the local listeners
(two processes: the Node worker, and one Python process hosting everything else as threads), ran the real A2A and
MCP exchange over loopback, and tore down cleanly (the output's last section reports ports and child
processes).

### 3. Automated tests

| Suite | Command (from `src/`) | Result at `342ed83` [internal record] | Result for this package [run here] |
|---|---|---|---|
| Contracts | `.venv/bin/python -m unittest discover -s contracts/tests -t .` | 64 pass | 64 pass |
| System of record | `... -s services/sor_erp/tests -t .` | 73 run, 1 to 3 fail | 73 run, **3 fail** (the three concurrency tests in `test_idempotency.py`, `ConnectionResetError`); the reviewer's seven runs failed 1 to 3 each, never 0 |
| Authorization server | `... -s services/authz/tests -t .` | 51 pass | 51 pass |
| CLI | `... -s cli/tests -t .` | 31 pass | 31 pass |
| Worker (TypeScript) | `cd agents/worker_ts && node --test test/*.test.ts` | 29 pass | 29 pass |
| Smoke | `.venv/bin/python harness/integration/smoke_erp_verifier.py` | exit 0 | exit 0 |
| End to end | `.venv/bin/python -m unittest harness/e2e/tests/test_e2e.py` | 4 pass | 4 pass |
| Adversarial pack | `.venv/bin/python harness/adversarial/run_adversarial.py --out <new dir>` | exit 1 by design | exit 1; same recorded state (false `within_authority` in C4 and L3; protocol `conformant` despite a write that bypassed MCP in C4 and L1; seven field mismatches in C2, E2, L1, L2 where the verifier became stricter than the locked expectations) |
| Verifier | `... -s verifier/tests -t .` | 500 pass (23 min on a loaded machine) | **500 pass** in 1,442 s (24 min), exit 0 (run on the pre-publication assembly copy, whose `src/` is the same code) |
| Enforcement point | `... -s services/erp_mcp/tests -t .` | 96 pass (29 min; one test sends 100,000 requests) | Not completed for this package: the run was still going when the package was assembled. The internal record stands |
| Coordinator | `... -s agents/coordinator_py/tests -t .` | 52 run, 1 fail (75 min) | Not run for this package when it was assembled (about 75 min). The internal record stands, including its one failure |

The first eight rows are what `scripts/verify-fast.sh` runs (80 seconds here). The last three are slow because they
contain resource-exhaustion tests with tens of thousands of requests.

Tests on other lines, **[internal record], not re-run**: control plane 88 run, 0 fail, 7 skipped at `93ecf548` (and
does not start at `16b6918` without that fix); external-agent verifier 66 pass at `3979c22`; 45-case regression and
the evidence-integrity harness not re-run in the last internal pass either; interface 681 unit and 452 browser tests
as reported by its workstream.

Note on dates and ids in run output: run directories and the adversarial report print a short commit id. It is the
commit of the copy the run was made from (this package's commit when you run it), never the internal trunk's.

**Test completeness.** [inferred] Strong on the verifier's decision logic and on negative cases. Thin on the harness
itself (47 lines of tests for about 2,000 lines). No property-based testing, no fuzzing beyond hand-written cases,
no coverage measurement, no performance baseline. There are about nine hand-written resource-exhaustion tests, one of
which asserts an absolute wall-clock limit (ENG-06).

### 4. Known failures on the baseline

| # | What | Cause | State | Ticket |
|---|---|---|---|---|
| 1 | Three concurrency tests in `src/services/sor_erp/tests/test_idempotency.py` fail with `ConnectionResetError` under 20 or more simultaneous connections | The simulator's listener uses the default backlog of 5 (`src/services/sor_erp/server.py`, class `_Listener`). Measured internally: the kernel's listen-overflow counter rises during a failing run and not with a backlog of 128 | One-line fix on a branch; not on the trunk | ENG-01 |
| 2 | `test_100000_delegations_through_the_running_worker_take_seconds_and_stay_flat` asserts under 240 seconds and fails | Not load. A stall inside the test's own stand-in server accounts for most of the time; with that removed it still takes about 278 seconds on Linux. The flatness assertion passes | Open founder decision on what the limit means and on which machine | ENG-06 |
| 3 | The adversarial pack exits 1 | By design: it reports documented-limit false acceptances | Recorded state is the reference | `src/harness/adversarial/LEAD-NOTES.md` |

### 5. CI, automation and gates

| Item | State |
|---|---|
| CI workflow | Written (`engineering/foundation-branch/github-proposed/workflows/quality.yml`), actions pinned to commit ids, read-only token. **Never run.** Run time on a hosted runner unknown |
| Test runner and gates | Written on the foundation branch. **Not controls**: the third review round forged a full pass on a red commit three ways. Open ticket ENG-07 |
| Branch protection | Not available on the hosting plan in use for a private repository. Nothing enforces review |
| Secret, dependency-vulnerability, licence scanning | None |
| Type checking | Not gated. 88 errors reported on two packages |
| Formatting | Never applied; deliberately not gated |

### 6. Dependencies and reproducibility

- Python: 5 direct, 45 installed, from `uv.lock`. Node: 3 direct, 79 installed, from `package-lock.json`, with install
  scripts disabled. Installed cleanly from a fresh copy here. [run here]
- **`npm ci` reports one critical advisory**: `cross-spawn` 7.0.6 (GHSA-ghv9-86vm-4v8m per `npm audit`), a transitive
  dependency of `@modelcontextprotocol/client` 2.4.0. The project has not assessed it: whether the worker's use of the
  MCP client ever reaches it is unchecked (the worker's own source does not spawn processes). The lock file is
  unchanged because a bump requires the dependency review to be repeated. This is what having no dependency scanning
  looks like in practice.
- `cedarpy` 4.12.2 is a third-party binding whose bundled Cedar engine is inside a published advisory range (memory
  exhaustion in the policy parser). Accepted under three conditions: static policy text, any evaluation error is a
  deny, permit-only policies. To be revisited before anything leaves loopback. (ADR-010)
- **Control-plane dependency pinning** [internal record]: the control plane pins a digest of its installed
  dependencies and refuses to start if they differ, which is the right failure. The pin as first written hashed files
  that embed the install path, so it matched only the machine that made it and the control plane did not start from a
  fresh clone. A fix excludes those files; it was reviewed by an AI session with no High or Medium finding and three
  Low open, and is not integrated (CP-T42). A related risk: the package manager hard-links installed packages to a
  shared cache, so an in-place write in one environment changes every checkout, and the pin is checked at start only.
- The external-agent labs (a Git host, a CRM, a local model) lived in containers that no longer exist. Their results
  cannot be reproduced until the lab is rebuilt from committed steps (LAB-01, waiting on approval).

### 7. Security-review status

| Subject | Reviews | Outcome |
|---|---|---|
| M1 slice (this package) | Five rounds, AI sessions, scripts in `src/docs/review/` | The last round examined commit `e2eb83d`. **Everything after it is unreviewed**: the fixes for the round-5 findings (AA-049, AA-050, AA-051, including one High, after the reviewer wrote that the protocol conclusion was not fit until AA-049 was fixed), the second expectation set (AA-039), the adversarial pack (AA-055) and the last verifier fixes (AA-057, AA-058). That is about 20 non-test product files with roughly 800 lines added and 120 removed (`git diff --shortstat e2eb83d 342ed83` over the product directories, tests excluded). The internal risk register names only AA-057/058 here; the trunk history shows the larger set |
| Control plane | Four rounds | Highs reported closed; RR-10 and RR-11 Medium open |
| External-agent line | Reviewed | Two P0 open (EA-T26, EA-T38) |
| Evidence integrity | Six rounds reported by its workstream (the state inventory records four) | No High or Medium reported open; Low findings open. Not checked for this package |
| Quality gates | Three rounds | 5 High open |
| This review package | One technical review and one security review of the first candidate, and a re-check of the corrected one, by AI sessions | `reviews/REVIEW_RECORD.md` |

No human security review of anything. No penetration test. No threat model review by a security professional.

### 8. Engineering risks

Ranked roughly by how much they could mislead a user of a report.

| Risk | Detail | Ticket |
|---|---|---|
| **Authorization evidence is not independent** | `within_authority` rests on the enforcement point's own decision log. Cross-checks against the authorization server catch some inconsistencies. A consistent forgery by the enforcement point, or a write made directly in the database, is not caught: 22 false acceptances across 12 documented-limit cases in the 45-case suite [internal record]; on this baseline's 20-case pack, false `within_authority` in C4 and L3 [run here] | RC-01, RC-06, RC-07, RC-13 |
| **Report text overstates coverage** | A limit sentence says the log "was checked against records the enforcement point does not author". It appears in every report, including the demo output in `examples/reports/`. Corrected wording is on a branch with five Medium follow-ups | RC-02 |
| **Cross-task attribution under shared credentials** | On the external-agent line, records are attributed by account and time window. A later write by the same account makes an earlier task report a false `outside_authority`. A time-window fix would let a credential holder launder a write into another task. The first attribution model proposed failed review and was withdrawn. No code exists. Blocked on a founder decision about what a report may say for an account not provably bound to one task | EA-T26 |
| **External-agent source completeness** | One reader stops at the first short page; a criteria version returned a false `verified` when an out-of-scope action was on a second page; integration declarations are not read by any code | EA-T34, EA-T33, RC-17 |
| **Credential handling in the external-agent verifier** | A snapshot step sends the verifier's credentials to an endpoint chosen by untrusted input | EA-T38 |
| **Untrusted-code isolation** | Agent runs are not confined at the OS level on the baseline, and in the demo the verifier runs in the same process as the coordinator. In one research lab, the lab's oracle ran as the same user as the code under test; the fix was reviewed as insufficient. Rule adopted: verifier-side secrets and state never live on a host that runs untrusted code with a host-visible sandbox | CP-T41, CP-SCRUB, and research-line tickets |
| **Evidence integrity and signing-key custody** | Nothing on the baseline is signed. The research prototype has no custody design (who holds keys, who holds the relying party's state, how revocation works). Signing before the authorization fixes would make wrong reports look stronger | RC-18, and research-line tickets |
| **Safe release and promotion** | The control plane's gate can pass a finished-but-wrong run under a new workflow version (RR-10, open after a partial fix). Its OS user can rewrite the event chain (RR-11). Approver names are typed, not authenticated. A local gate does not bind at the Git host | CP-T34, CP-T04, CP-T02 |
| **Gate treats weak and strong authorization alike** | A run whose authorization rests only on the enforcement point's log can still be `ready` | RC-15 |
| **Reproducible test baseline** | Two red suites; a wall-clock limit used as a merge gate; slow suites (over two hours in total on a shared machine) | ENG-01, ENG-06 |
| **Research components not integrated** | The two research lines are research code. The internal recommendation is to re-implement behind tickets, not to merge. Whether evidence integrity leaves research is an open founder decision | founder decision |
| **Reading a Git host's checks can give a false pass** | Relevant to the chosen first use case. A conclusion drawn from check results can be wrong because check names are chosen by the workflow author, a test job was cancelled or skipped, CI runs under a shared identity, a status was written by the party being checked, or approvals are weak. Reproduced internally on an earlier prototype, including two instances in its stored real records; one of the causes needs no attacker. Related: on one research lab, a positive attribution rested on the workflow system's own claim about what it changed | VER-01, CP-T29, and research-line tickets |
| **Unintegrated lines** | The external-agent line was built on a control plane from before its integrity fixes and has never run with them | VER-01 |
| **Single point of failure** | One founder. Only the foundation branch, which carries the trunk history, is on a private remote. Every unmerged line described in this package exists on one laptop and as bundles in a shared folder (blocked on a founder decision) | ENG-02 |

### 9. Reliability limitations

Each service has its own entry point, but in every run shipped here all Python services share one process
(section 2). Standard-library HTTP servers, SQLite, no persistence strategy beyond a run directory, no
retries or backpressure design, no observability beyond run records, fixed ports in one evaluation script on an
unmerged line. The verifier has bounded reads and size limits on every external value, which is the one place
resource exhaustion was treated seriously.

### 10. Architectural assumptions that need validation

Listed in `02_SYSTEM_ARCHITECTURE.md` section 4.

### 11. Code quality baseline [internal record]

On the trunk, which is what this package contains: 85 lint findings with suppression comments ignored, 55 of them
broad exception handlers (internal backlog, ENG-05); the reviewer of this package counted 153 `# noqa` comments in
`src/`. Not triaged.

For context, measured internally with ruff 0.16.9 on a local merge of the product and research lines (larger than
this package; the internal records disagree on one figure, 97 or 89 broad handlers): about 47,000 lines of Python including tests; 31 unused imports or variables; about 97 broad exception handlers when
suppression comments are ignored, of which four were spot-checked and two did not fail closed; 48 `subprocess` calls
without `check`; 26 string-built SQL statements in simulator and lab code; 98 functions over the complexity
threshold; 227 of 308 files would be changed by an auto-formatter. Not triaged (ENG-05).
