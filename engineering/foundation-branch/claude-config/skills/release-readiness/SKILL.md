---
name: release-readiness
description: Decide whether a branch is ready to be proposed for merge to main. Use before opening or marking ready any pull request that targets main. It never merges.
---
1. `git status` clean; record the candidate commit.
2. `AA_BASE=<target branch> tools/quality/verify.sh` (full, not `--fast`) at that commit. The last line must begin
   `result: FULL PASS at` followed by the candidate commit, with no `GATE FILES CHANGED` notice (if there is one, the
   founder reads that diff). A `--fast` summary never counts. If it does not, stop: name each failing test and its ticket in a decision request. Only the
   founder can accept a merge over a red suite.
3. Check the gate lines in that summary name the target branch as base. A base that cannot be resolved is a failure.
4. For security-sensitive changes: an independent review file exists for this exact commit, every High is closed or
   accepted in writing by the founder, and later commits change documentation and the frozen manifest entry for the review only
   (`git diff <reviewed> HEAD --stat`).
5. Ticket, backlog row, `CURRENT_STATE.md`, and any ADR are updated.
6. Fill the pull request template. State what was not tested.
7. Stop. Merging to `main` is a founder decision.
