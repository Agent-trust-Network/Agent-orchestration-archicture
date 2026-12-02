---
name: aa-security-review
description: Independent adversarial review of a security-sensitive change at an exact commit. Use when a ticket marked security-sensitive reaches Review. The reviewer must not be the implementer.
---
1. Record the exact commit under review. If you wrote any of the change, stop and say so.
2. Read the ticket, its pre-registration, and the diff. Do not read the implementer's result summary first.
3. Run the suites yourself (`docs/engineering/VERIFY.md`). Record commands, exit codes and counts.
4. Reproduce the earlier attacks recorded for the touched files (`docs/review/scripts*`; on `cp/*` also
   `docs/control-plane/security-scripts*`). If that is too many to run, say which you ran and which you did not.
5. Write new attacks aimed at a wrong `verified`, a wrong `within_authority`, a false blame, or a lost uncertainty:
   missing or partial records, wrong task, wrong actor, replay, tamper, late action, scope overreach, source outage,
   shared account, consistent forgery by the party whose log is believed.
6. Check that no locked expectation, criterion or kept run changed: `python tools/quality/frozen_check.py --base <target branch>`. Read the diff of
   `tools/quality/` yourself: the gates run from the tree under review.
7. Write the review to `docs/review/<ticket>-review-<n>.md` verbatim as your own, scripts beside it. Each finding:
   severity, concrete failure scenario, reproduction. End with what you did not test.
8. You are a model reviewer. Say so. Your review is not a human security review and is not approval to merge.
