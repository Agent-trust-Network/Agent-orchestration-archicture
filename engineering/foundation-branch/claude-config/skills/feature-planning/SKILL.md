---
name: feature-planning
description: Turn a request or finding into an execution-ready ticket in backlog/tickets. Use before any implementation work that has no ticket file.
---
1. Search first: `git grep` the capability across `main` and the lines in `docs/engineering/CURRENT_STATE.md` §2, and
   check `backlog/PRODUCT_BACKLOG.md`. If it exists, extend that ticket; do not open a duplicate.
2. Classify what exists: implemented, partial, unverified, blocked, not started, each with how you checked.
3. Copy `backlog/TEMPLATE.md` to `backlog/tickets/<ID>.md`. Keep the original id if the item already has one.
4. Write acceptance criteria as Given / When / Then that someone who did not build it can check with a command.
5. Name the negative and adversarial cases from `docs/engineering/INVARIANTS.md` that apply. For security-sensitive
   work, name who writes the pre-registration and who reviews; neither is the implementer.
6. Name every consumer of any contract or report field you touch.
7. State what is out of scope and what you will not build.
8. Add the row to `backlog/PRODUCT_BACKLOG.md` at its rank, with dependencies. A founder decision is a dependency:
   cite it by id and do not mark the ticket Ready if it blocks the first step.
