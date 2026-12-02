# 7. Product roadmap

A summary of the internal roadmap at foundation commit `27d9889` (2026-12-02). The internal document gives no dates,
because no velocity has been measured, and neither does this one. Everything here is a plan, not a commitment.

## Working thesis and its validation status

A software team registers a task and its delegated authority, an agent it already uses does the work, and Agent
Assurance reads the system of record itself and produces a scoped report.

Assumed first user: an engineer or release owner who lets coding agents change repositories.

**Validation: none.** No customer, interview or pilot evidence exists for the buyer, the job or willingness to pay.
One internal study is contrary evidence for the simplest form of the idea. The roadmap is ordered so that the first
thing a real person could try is reached with the fewest features.

## Milestones

### M0. Trunk and truth (next)

A baseline that can be trusted before any feature is added. Eight exit criteria, each a command with an expected
output or a file that must exist.

| # | Requirement | State on 2026-12-02 |
|---|---|---|
| 1 | Canonical, recoverable repository | Blocked on a founder decision about publishing the internal repository |
| 2 | Reviewed rules and gates | Not met: third review found 5 High in the gates (ENG-07) |
| 3 | Reproducible dependencies and environments | Control-plane pin fix reviewed, not integrated (CP-T42); lab rebuild waits on approval (LAB-01) |
| 4 | Green baseline | Two red suites (ENG-01, ENG-06) |
| 5 | Integration sequence that respects security dependencies | Not started |
| 6 | Corrected authorization reporting | **Not met.** Partial wording fix reviewed: the overstatement survives in two other texts, five Medium follow-ups (RC-02); the join of status changes to decisions not started (RC-01) |
| 7 | Pre-registered requirements for task attribution | Blocked on a founder decision (EA-T26) |
| 8 | Review of each merged change at its exact commit | Partly present |

Not in M0: any new feature, the API, the interface, signing.

### Milestone A. One independently verified software task

Not to start until the baseline is green, the integration sequence has run, the authorization reporting is corrected
and the attribution fix has landed. One narrow path built only from what exists: registered task and authority
(control plane), an external agent doing work in a Git host, independent retrieval, the three conclusions, a scoped
report, a read-only API, the interface.

Security blockers the internal roadmap places across this path: no assurance claim about an external agent workflow
system until the lab's oracle is isolated from the code under test and attribution does not rest on that system's
own claim; and a gate that such a system cannot override before any release decision is shown. Reading a Git host's
check results needs the care described in `06` item 3.

Exit: on one base commit, one legitimate pass, one contradiction, one unauthorized action, one partial-evidence case
and one ambiguous-attribution case, each against criteria written by someone other than the verifier's author, with
no false pass and no false blame, each shown through the API in the interface with no overall mark.

### Milestone B. Portable accountability report

A report that can be checked offline and against independently held checkpoint state. Depends on a founder decision
about whether evidence integrity leaves research, and on key custody design. Exit: tamper, truncation, replay,
rollback, cross-task substitution and unknown signer all fail safely; a missing signature is never `verified`.

### Milestone C. Usable private pilot

The interface on real records, an SDK and CLI for external use, one system of record the project does not operate,
and a comprehension study with real participants. Needs founder approvals for recruitment, a hosted sandbox and
possibly spending.

### Milestone D. Customer-ready controls

Authenticated mandates and approvals, roles, tenant isolation, operations. Not planned in detail until Milestone C
produces evidence of demand.

### Later, demand-dependent

More systems of record and agent runtimes; monitoring and analytics. (Agent discovery has been mentioned as an idea;
it is in no internal record.)

## What will not be built

A gateway or policy enforcement product; an identity provider; agent detection; an orchestrator or workflow engine; a
tracing store; an LLM judge; an overall trust score; hosting.

## Feasibility: an honest reading

- M0 is ordinary engineering and is mostly blocked on decisions and on one person's attention, not on difficulty.
- Milestone A depends on two things that are not solved (challenges 1 and 2 in `06`). A version of A that states its
  reliance plainly and returns `not_establishable` for ambiguous attribution is achievable; a version that claims
  more is not, yet.
- Milestone B is feasible as cryptography and risky as product: it can make a wrong report look stronger.
- Milestones C and D need people the project does not have: users, and more than one engineer.
