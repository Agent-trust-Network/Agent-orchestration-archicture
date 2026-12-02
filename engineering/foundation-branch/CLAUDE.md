# Agent Assurance: repository operating instructions

Provider-neutral assurance for AI agents: what an agent did, whether it was authorized, and what can be shown
independently. Local prototype; not deployed, not certified. **An agent's claim that it finished is not proof.**

We do not build a gateway, an identity provider, an orchestrator, a tracing store, an LLM judge or an overall score
(`docs/architecture/adr.md` ADR-001; `docs/control-plane/22` on `cp/m1-integrity`).

## Start of every session

1. `git status` and `git log --oneline -3`. Read `docs/engineering/CURRENT_STATE.md` for branches, heads and open gates.
   It is a dated snapshot: when it disagrees with the repository, the repository wins and you fix the snapshot.
2. Read your ticket (`backlog/`), the ADRs it names, and the tests next to the code you will touch.
3. ADR-009 is in force: each ticket names the paths its engineer may write, engineers do not commit, and the lead
   session reviews, runs the tests and commits each ticket separately. Beyond ADR-009, by the role files: role
   agents never push, branch or edit the backlog. The founder allowed an isolated branch or worktree for the
   foundation work (2026-12-02); the lead uses one per ticket on that basis. ADR-015, which would make it the
   rule, is proposed (D-F5). Never commit to `main`.
   Who decides what: `docs/engineering/OPERATING_MODEL.md`.

## Invariants (full text and the test that guards each: `docs/engineering/INVARIANTS.md`)

1. Authorization, protocol, each outcome criterion and the claim relation stay separate. No overall verdict or score.
2. A criterion status is one of `verified`, `contradicted`, `stale_inapplicable`, `not_establishable`. The other
   closed vocabularies (authorization, protocol, claim relation, check results) are in
   `contracts/aa_contracts/enums.py`. A missing, partial or failed read is `not_establishable`, never a pass or a fail.
3. A claim, a provider event, a shared credential or a self-described receipt is not independent evidence.
4. An account is a credential, not a task and not an agent. Do not attribute across tasks without a binding the agent
   cannot choose.
5. A signature shows who issued a record and that it is unaltered. It never shows that the record is true.
6. Typed reviewer names are declared, not authenticated. A provider's approval is not human consent.
7. Integrity or contract-version errors fail closed.
8. Least privilege, pinned dependencies, loopback only. No credential goes to an endpoint taken from untrusted input.

## Gates (`tools/quality/verify.sh`; modes and results: `docs/engineering/VERIFY.md`)

- `AA_BASE=<target> tools/quality/verify.sh` is the only full run. It needs a clean tree and a base, runs both gates,
  every suite and the adversarial pack, and fails on a missing, short or skipped suite. `--fast` is partial and
  never exits 0. A full pass is evidence about one commit; it is not a review and not authority to merge. Review 03
  forged a full pass on a red commit three ways (ENG-07): until that is closed, read the suite logs, not the result line.
- `python tools/quality/frozen_check.py --base <target>`: pre-registered expectations, kept first runs and committed
  reviews never change. A criterion change is a new versioned file by an independent author, plus a founder decision.
- `python tools/quality/lint_ratchet.py --base <target>`: no new dead code, swallowed exceptions, shell or
  unsafe-deserialization findings; `# noqa` does not exempt a line. Do not reformat reviewed code for a linter.
- **The gates run from the tree they check, so a change to them approves itself.** A diff that touches
  `tools/quality/`, `.github/`, `.gitignore`, a lock file, `CLAUDE.md` or `.claude/` is read by the founder; the
  full run prints when that applies. CI has never run and branch protection does not exist (D-F2, D-F3).
- The lead adds a new pre-registration, first run or review to the manifest in the commit that adds the file
  (`frozen_check.py --add PATH`). No one else runs `--add`, and no one re-hashes an entry.

Not gated, so check by hand: every direct dependency was reviewed in AA-004, and adding or bumping one needs that
review repeated. A red suite is never "known": it has a ticket, and nothing merges to `main` over it without a
founder decision that names the failing tests.

## Writing code

- Smallest change that meets the ticket. No new abstraction, framework, service or helper layer for one use.
- Reuse before writing: search for an existing function first (`verifier/aa_verifier`, `contracts/aa_contracts`).
- No placeholder handlers, invented endpoints, mock values presented as real, or success-shaped defaults.
  A broad `except` must fail closed and say so in a comment. Some existing ones do not (ENG-05); do not copy them.
- Negative and adversarial tests come before the implementation and must be seen to fail once. Keep that first output.
- Never edit an expected output to make a failing implementation pass.

## Security-sensitive work

Anything touching trust boundaries, criteria semantics, approvals, signing, permissions, the release gate, the
quality gates or report fields is security-sensitive. Three different sessions are required: the `sdet` role writes
the expectations and negative tests and sees them fail; an implementer who did not write them makes them pass
without editing them; the `independent-reviewer` role, which wrote neither, attacks the exact commit. Nobody approves
their own work, and a reviewer's own new tests are checked by the lead, not by that reviewer. All reviewers so far are
model sessions started by the lead: that is separation of context, not human or organisational independence.
Report fields are consumed by the evidence-integrity manifest and the Design Lab contract: a field change names both.

## Founder approval is required for

Merging to `main`; deployment; spending or paid services; external accounts or credentials; contacting vendors,
customers or participants; changing frozen criteria; irreversible operations; enabling promotion. If blocked, write a
decision request with options and continue unrelated work. Never record a proposal as approved.

## Finishing a ticket

Report: ticket id; what changed and why; files; invariants touched; each command with exit code and counts at the
exact commit; failures by name; what was not run; limits; review status; next dependency. Update the ticket file, the
backlog row and `CURRENT_STATE.md` if a head or gate moved. Label every statement `tested`, `documented`, `inferred`,
`unverified` or `blocked`. Answer first, no ceremony; never drop a caveat, a negative result or an evidence item
to save words.

## Where things are

| Need | Place |
|---|---|
| State, branch map, open gates | `docs/engineering/CURRENT_STATE.md` |
| Backlog, ranked, with dependencies | `backlog/PRODUCT_BACKLOG.md`; M1 history in `backlog/README.md` |
| Ticket template and ready tickets | `backlog/TEMPLATE.md`, `backlog/tickets/` |
| Architecture decisions | `docs/architecture/adr.md` (append; never rewrite an accepted ADR) |
| Founder decisions, open and made | `docs/engineering/DECISIONS.md` |
| Roadmap and feature register | `docs/product/ROADMAP.md`, `docs/product/FEATURES.md` |
| Known debt and risks | `docs/engineering/RISK_REGISTER.md` |
| Path rules | `.claude/rules/` |
| Procedures | `.claude/skills/` |
| Roles and authority | `.claude/agents/`, `docs/engineering/OPERATING_MODEL.md` |
| Historical workstreams | `docs/engineering/LEGACY_CONSOLIDATION_REGISTER.md` |
