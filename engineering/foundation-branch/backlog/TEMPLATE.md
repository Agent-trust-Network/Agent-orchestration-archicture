# <ID> <Title>

| Field | Value |
|---|---|
| Type | Feature / Security / Test / Integration / Architecture / Documentation |
| Priority | P0 / P1 / P2 / P3 |
| Status | Backlog / Ready / In Progress / Review / Blocked / Done |
| Security-sensitive | Yes / No (Yes if it touches trust boundaries, criteria semantics, approvals, signing, permissions, the gate or report fields) |
| Expectations author | `sdet`, when security-sensitive: writes the pre-registration and negative tests; never the implementer |
| Implementer | role from `.claude/agents/`, or the lead; never the expectations author on a security-sensitive ticket |
| Independent reviewer | `independent-reviewer`; wrote neither the expectations nor the change; required when security-sensitive |
| Founder approval needed | none / decision id; say for which step |
| Branch from | exact ref that exists today (`git rev-parse` it); say where the verification tooling comes from if that ref lacks it |
| Permitted paths | the only directories the implementer may write |
| Depends on | ticket ids; founder decisions by id |
| Complexity | Small / Medium / Large |

**User and job.** Who needs this and what they are trying to do.

**Problem and evidence.** What is wrong today, with file and line or a committed report. No customer evidence is
invented: say "no customer evidence" when there is none.

**Current code status.** implemented / partial / unverified / blocked / not started, and how that was checked.

**Goal.** One paragraph. **Non-goals.** What this ticket will not do.

**Affected contracts and consumers.** Schemas, report fields, and who reads them (evidence-integrity manifest,
Design Lab contract, release gate).

**Trust boundary.** Which principal's records are believed, and what changes.

**Acceptance criteria** (Given / When / Then, each checkable by someone who did not build it)

**Negative and adversarial tests.** Written and seen to fail before the implementation. Name the pre-registration
file and who writes it.

**First executable step.** One command or file to write that can start today without any decision. If none, the status is Blocked, not Ready.

**Verification commands.** Exact commands from `docs/engineering/VERIFY.md`, each with the result expected today and after the change.

**Rollout and rollback.** How it lands and how it is undone.

**Out of scope.**

**Evidence of completion.** Commit, commands with exit codes and counts, raw log paths, review file. _None yet._
