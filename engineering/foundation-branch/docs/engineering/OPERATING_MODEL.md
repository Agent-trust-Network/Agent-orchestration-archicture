# Operating model: who may do what

2026-12-02. Proposed with the foundation branch; in force on that branch, not approved for `main` (decided together
with D-F5, as its own line in the founder's answer). It adds no
new agent: the roles below are the files already in `.claude/agents/` plus the founder and the lead session.

| Role | Held by | Decides or does | May not |
|---|---|---|---|
| Founder | David | Security-sensitive direction; changes to frozen criteria; merges to `main` and any protected branch; anything irreversible; spending, accounts, outreach, publication; product priorities and what "accepted" means (the product-owner role, see below) | n/a |
| Lead coordinator | the lead Claude session of a thread | Ticket assignment; branch and worktree creation; running the tests; committing each ticket separately; integration planning; the backlog, `CURRENT_STATE.md`, `DECISIONS.md` rows (as requests); adding files to the frozen manifest | Approve its own security-sensitive change; merge to `main`; mark a decision approved; change a frozen file |
| Implementation agent | `platform-engineer`, `integration-engineer`, `security-engineer`, `verification-engineer`, or the lead when the change is small | Changes inside the ticket's permitted paths on the ticket's branch | Commit; edit expectations, tests written by `sdet`, the backlog or the gates; review its own work |
| SDET | `sdet` | Pre-registered expectations, negative tests, reproducible test specifications, regression coverage; sees them fail first | Implement the change it specified; edit product code |
| Security reviewer | `independent-reviewer` (and `ux-reviewer` for rendered text) | Attacks the exact candidate commit; writes new adversarial cases; reports what it did not test | Review a change it implemented or specified; fix what it finds; approve a merge |
| Product owner | the founder; the lead drafts | Roadmap priorities, requirements, acceptance criteria. The lead and `product-researcher` propose; nothing is a requirement until the founder has seen it | n/a |

## Rules that follow

1. A security-sensitive ticket needs three different sessions: expectations (`sdet`), implementation, review. A ticket
   that names the same session twice is not Ready.
2. A reviewer's finding is closed by a different session's fix and, for High findings, a further review of the fix
   at its exact commit. "The author reports it fixed" is recorded as `unverified`.
3. Every reviewer so far is a model session started by the lead with a prompt the lead wrote. That gives separation
   of context. It does not give human judgement, organisational independence or a second GitHub identity, and no
   record may describe it as any of those.
4. One GitHub account owns the repository. Two accounts would not by themselves be independent review either: what
   matters is that someone other than the author reads the diff. Until D-F2 is decided, the founder reading the diff
   of gate and policy files is the only control over those files.
5. Typed approver names in any record are declared, not authenticated (invariant 6). A founder decision is recorded
   with the date and the place it was said.
6. When a role file, this file, `CLAUDE.md` and an accepted ADR disagree, the accepted ADR wins and the others are
   fixed in the same change.

**When the lead is the implementer** (review 03, H14). The lead may implement only a small change that is not
security-sensitive. If it did implement a security-sensitive change (CP-T42 is one), it does not judge the
reviewer's new tests and does not hold the only copy of the review: a second reviewer session checks those tests,
the review file is committed unchanged in the commit after it is received, and the ticket says that the rule was
not met. One git identity writes every commit, so who wrote what is a record kept by the lead, not something the
repository can show.

