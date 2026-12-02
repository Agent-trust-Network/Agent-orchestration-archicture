# 4. Engineering standards and how AI coding agents are used

This document separates three things: practices that are **implemented and exercised** on the baseline, practices
that are **written and in force on an unmerged branch**, and practices that are **proposed**. The files themselves
are in `engineering/foundation-branch/`, copied unchanged from internal commit `27d9889` (a branch that has not been
approved for merging).

## 1. How the code gets written

The project is built by AI coding agents under one founder. The operating model
(`engineering/foundation-branch/docs/engineering/OPERATING_MODEL.md`) defines the roles:

| Role | Held by | May | May not |
|---|---|---|---|
| Founder | One person | Decide security-sensitive direction, merges to the trunk, anything irreversible, spending, outreach, priorities | |
| Lead coordinator | The lead AI session of a workstream | Assign tickets, create branches, run tests, commit each ticket separately, plan integration | Approve its own security-sensitive change, merge to the trunk, mark a decision approved, change a frozen file |
| Implementation agent | A role-specific AI session (`claude-config/agents/`) | Change files inside the ticket's permitted paths | Commit, edit expectations or tests written by the test role, review its own work |
| Test engineer (`sdet`) | A separate AI session | Write pre-registered expectations and negative tests, and see them fail first | Implement the change it specified |
| Independent reviewer | A separate AI session | Attack the exact commit, write new adversarial cases, report what it did not test | Review what it implemented or specified, fix what it finds, approve a merge |

The agent role definitions, path rules and procedures are in `engineering/foundation-branch/claude-config/`
(renamed from `.claude/` so that they are not active configuration in this repository). The root instruction file is
`engineering/foundation-branch/CLAUDE.md`.

**What this gives and what it does not.** Separate sessions give separation of context: the reviewer has not seen the
implementer's reasoning and is told to distrust its report. It does not give human judgement, organizational
independence or a second accountable identity. The internal records say this in every place it matters, and so does
this package: **every "independent review" referred to here was performed by an AI model session started by the lead
session. No human has reviewed any security claim.** One git identity wrote every commit, so who wrote what is a
record kept by the lead, not something the repository can show.

## 2. Practices implemented and exercised on the baseline

Evidence for each is in `src/`.

| Practice | Evidence in this package |
|---|---|
| **Pre-registered expectations.** Expected results are committed, and for the later sets hash-locked, before the first scored run | `src/harness/e2e/PREREGISTRATION.md`, `PREREGISTRATION-v2.md`, `expectations*.json`; `src/harness/adversarial/PREREGISTRATION.md`. `run_adversarial.py` refuses to score if the expectations file's sha256 changes |
| **Results reported as they are, including misses.** | `src/harness/e2e/RESULTS.md`, `FINDINGS.md` (15 findings from the first full run); `src/harness/adversarial/RESULTS.md` and `LEAD-NOTES.md` (predicted misses and one predicted false `verified`) |
| **Adversarial review kept as received, with the attack scripts.** Five rounds on the M1 slice | `src/docs/review/AA-012-review-01.md` to `-05.md`, `scripts*/`. Round 1: 92 attacks, 24 succeeded. Round 4: 93 cases, 27 succeeded. Findings became tickets AA-026 to AA-052 (`src/backlog/README.md`) |
| **Tests before fixes for review findings.** | Test files named for the tickets (`src/verifier/tests/test_aa026_grant_source.py`, and so on). The kept first failing outputs are omitted from this package because they embed a local path (see provenance) |
| **Pinned, reviewed dependencies.** Five direct Python and three direct Node dependencies, each reviewed for publisher, licence, advisories and install scripts; lock files; `npm ci --ignore-scripts`; resolution limited to releases older than two weeks at review time | `src/docs/integration/AA-004-compatibility.md`, `src/pyproject.toml`, `src/uv.lock`, `src/agents/worker_ts/package-lock.json` |
| **Fail closed.** Errors in token validation, grant checks or policy evaluation are a deny; source read errors are `not_establishable` | `src/services/erp_mcp/`, `src/verifier/aa_verifier/collect.py`, `http_source.py` |
| **Loopback only, per-run ports and per-run secrets.** | `src/harness/e2e/topology.py` |
| **Decision records.** | `src/docs/architecture/adr.md` (ADR-001 to ADR-010; ADR-008 is the lead session's own reading and waits for the founder's confirmation; ADR-009 is contradicted by the foundation branch's proposed ADR-015) |
| **A ticket is done only with evidence in its file.** | `src/backlog/` |

## 3. Invariants and what guards them

Summarized from the internal invariants file at `27d9889` (not a verbatim copy). "Guard" means a
test or check that fails if the invariant is broken. A rule without a guard is listed as a gap.

| # | Invariant | Guard on the baseline | Gap |
|---|---|---|---|
| I1 | Authorization, protocol, each criterion and the claim relation are reported separately. No overall verdict or score | `test_report_render.py::test_three_separate_sections_claim_line_and_limits`; the schema has no overall field | Nothing stops a new consumer (an interface, a gate) from deriving one |
| I2 | Criterion status is one of `verified`, `contradicted`, `stale_inapplicable`, `not_establishable` | `aa_contracts/enums.py`; contract tests | None known |
| I3 | A missing, partial, truncated or failed read is `not_establishable` | `test_false_acceptance.py::test_fa_truncated_page_cannot_verify_absence_or_count`; `test_authorization.py::test_fa_incomplete_log_never_within_even_if_everything_else_is_clean`; `test_aa049_051_protocol.py::test_passing_records_of_an_incomplete_read_do_not_pass` | On the external-agent line one reader stops at the first short page (EA-T34, open) |
| I4 | The agent's claim is shown as a claim and never used as evidence | `test_report_render.py::test_claim_line_says_it_is_not_evidence`, `::test_fa_claim_text_cannot_forge_report_lines` | None known |
| I5 | Records are bound to a task by the enforcement point's stamp, not by anything the agent writes | `test_aa057_058.py`; adversarial case E2 | **Open** on the external-agent line: attribution by account and time window gives a false `outside_authority` (EA-T26) |
| I6 | Authorization is never `within_authority` when any check is `not_establishable` or coverage has a gap | Adversarial pack, 12 should-catch cases | **Open:** the conclusion rests on the enforcement point's own log; 12 documented-limit cases give 22 false acceptances in the 45-case suite; a limit text overstates coverage (RC-01 to RC-05) |
| I7 | Pre-registered expectations and kept first runs never change | A hash check inside `run_adversarial.py`; a manifest check on the foundation branch | The second end-to-end expectation set is protected only by the manifest; the manifest covers the trunk only; and the manifest check is one of the gates that review showed is not yet a control (section 4) |
| I8 | A signature or hash chain shows origin and integrity, never truth | Stated in the research line's documents | Research only; nothing on the baseline signs anything |
| I9 | Reviewer and approver names are declared, not authenticated | Wording at gate G7 on the control-plane branch | No authentication exists (CP-T02) |
| I10 | Integrity and contract errors fail closed | Contract tests; failed `SourceResult` in the verifier's readers | Two review-1 attacks on the contract package still succeed (validator and parser disagree on 7 paths; a recursion crash on deep input; AA-029, AA-031). Behaviour for an unknown major version of a run file is unspecified (INT-14) |
| I11 | No new swallowed exceptions, shell execution or unsafe deserialization | A lint ratchet on the foundation branch | 85 existing findings not triaged (ENG-05); of four broad exception handlers spot-checked, two did not fail closed. The ratchet does not see `contextlib.suppress`, files without `.py`, or TypeScript |
| I12 | Dependencies are pinned and reviewed | Lock files; the AA-004 review | No automated vulnerability or licence scan |
| I13 | The implementer does not approve its own security-sensitive change | Process only | Not mechanically enforceable with one repository owner and no branch protection |

## 4. Practices written on the foundation branch, not yet controls

`engineering/foundation-branch/tools/quality/` holds a test runner and two gates (a frozen-evidence manifest check and
a lint ratchet; the manifest data file itself is not in this package), and `github-proposed/` holds a CI workflow, a code-owners file and a pull request template.

Their honest status, from the internal records:

- The gates were attacked by three successive AI review rounds. Round 1 broke the first version. Round 2 found 22
  ways around the fixes, and the gates were rebuilt. **Round 3 found 29 more, 5 of them High: a full pass was obtained on a commit with a failing
  suite in three different ways, and nothing was actually compared against the trunk.** They have not been rebuilt
  since. The fix is an open ticket (ENG-07: failing cases first, a different implementer, then a fourth review).
- The gates run from the tree they check, so a change that edits the gate passes its own check. Only a person reading
  that diff can control that, and nothing forces it: the hosting plan in use does not offer branch protection for a
  private repository.
- **The CI workflow has never run on any runner.**
- No secret scanner, dependency vulnerability scanner or licence scanner runs. Type checking is not a gate (a type
  checker reports 88 errors on the contracts and verifier packages).
- The code has never been auto-formatted, and the project decided against adopting a format gate because it would
  rewrite reviewed code (proposed ADR-012).

These files are included because they show how the project thinks about gates, and because the review history is a
fair sample of the process working as intended: a control was claimed, attacked, and found not to be one. They are
not runnable from this package (they compare against git history that is not here).

## 5. Proposed

ADR-011 to ADR-015 (one trunk with a fixed integration order; ratcheting gates; a frozen-evidence manifest; an
authorization conclusion must state what it rests on; one worktree per ticket) are **proposed** and wait for a founder
decision. Their text is not in this package (see `10_SOURCE_PROVENANCE.md`); ADR-001 to ADR-010 are in
`src/docs/architecture/adr.md`.

## 6. Where the process has failed

A reviewer will find these anyway, so they are listed.

- **Parallel workstreams diverged.** The trunk has not moved since 2026-11-17. At least five lines of work were built
  on it or on each other without merging back, and several edited the same backlog and decision files in parallel.
  Duplicate fixes were written for the same defect in two places.
- **First results that looked complete and were wrong.** The internal risk register records several: a forged replay
  accepted, a headline result withdrawn, a scorer that rated a harness with no tests highly. In each case the thing
  that caught it was a separate reviewer working against pre-registered expectations.
- **Rules that were not met.** For at least one security-sensitive fix the expectations and the implementation came
  from the same session; the ticket says so.
- **Documentation volume.** The internal repository carries a large amount of generated reports and run output next
  to the code. Much of it is evidence worth keeping; some of it is overhead.
- **Code quality debt.** Broad exception handlers behind suppression comments, long functions (the protocol module is
  933 lines), string-built SQL in the simulators, `subprocess` calls without `check` in harness code. None triaged.
