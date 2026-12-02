# ENG-07 Close the round-3 findings in the quality gates

| Field | Value |
|---|---|
| Type | Security |
| Priority | P0 (blocks M0 row 2 and the foundation merge) |
| Status | Backlog: first step can start today |
| Security-sensitive | Yes (the quality gates) |
| Expectations author | `sdet`: turns the reviewer's scripts into committed failing cases; not the lead, which wrote the gates |
| Implementer | a session that wrote neither the cases nor review 03; not `sdet` |
| Independent reviewer | `independent-reviewer`, round 4, at the exact commit; not the round-3 reviewer's session |
| Founder approval needed | none to implement; the diff touches `tools/quality/` and `.github/`, so the founder reads it (CLAUDE.md, Gates); D-F2 for the part no code can close |
| Branch from | `claude/project-thread-y1b02j` at the commit that adds this ticket |
| Permitted paths | `tools/quality/`, `.github/`, `docs/engineering/VERIFY.md`, `.claude/skills/contract-check/` |

**Problem.** `docs/review/ENG-foundation-review-03.md` (267061da) obtained `result: FULL PASS`, exit 0, on a commit
whose system-of-record suite fails, three separate ways, and showed that against the only trunk (342ed83) neither
gate compares anything. The gates are not controls. Scripts: `docs/review/scripts-eng-03/`.

**Acceptance criteria** (each is a committed case that fails at 6b45921c's gates and passes after; the reviewer's
suggested fix is in the review table, the implementer may choose another that meets the case):

| Finding | Case that must fail the gate |
|---|---|
| H1, H7 | Against a base without a manifest: a frozen file edited and re-hashed, a deleted review, a dropped frozen directory, a manifest cut to one entry, a raised lint allowance. A base that names itself as the trunk on a line without a manifest |
| H2, H10 | A product module that prints a fake `Ran N tests ... OK` and exits 0; a red test marked `expectedFailure` |
| H3 | An ignored root-level `bisect.pyc`; a planted module hidden by `GIT_CONFIG_*`; a tracked file under `--skip-worktree` |
| H4 | `run_adversarial.py` edited to write the recorded state without running; a verifier change that alters reason codes or authorization findings while statuses stay |
| H5 | A new swallowed exception entered through `--moved` |
| H6 | A tracked file under `__pycache__` in a frozen directory |
| H8 | Gate change in commit N-1, trivial commit N, `AA_BASE=HEAD~1`: the summary must name the resolved base and list the gate files |
| H11, H12 | A handler inside a nested `node_modules` or behind an alias; a `test_*.py` in a subdirectory that is not collected; tests replaced by empty ones with the count kept |
| H9 | Workflow: ancestry by `git merge-base`, Node pinned exactly. Stays "never run" until D-F3 |
| H23, H24 | Path check by token, not by line; the four remaining tracebacks become `fail()` |

**Out of scope, stated so nobody claims it.** A change to the gates still approves itself (G10, H28): only branch
protection with a human reading gate diffs closes that (D-F2). ENG-07 done does not make the gates "verified"; a
round-4 review at the exact commit does, for the cases it ran.

**First executable step.** `sdet` ports `q1_frozen_base.sh`, `q5b_lint.sh`, `q6_full.sh`, `q6_full_p2.sh` and
`plant_bisect.py` into `tools/quality/tests/` as cases with the three slow suites stubbed the way the reviewer did,
runs them, and keeps the first failing output.

**Evidence of completion.** _None yet._
