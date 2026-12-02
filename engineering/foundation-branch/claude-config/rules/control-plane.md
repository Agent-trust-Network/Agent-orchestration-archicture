---
paths:
  - "control_plane/**"
---
# Control plane

`control_plane/` is on `cp/m1-integrity`, not yet on `main`. The reviews and decision AR-2 are in `docs/control-plane/` there.

- Reviewed at exact commits (reviews 05a to 05h). Any code change here re-opens review for the changed files.
- An approval never overrides a failed gate condition. Promotion stays local and labelled.
- Reviewer and acknowledger names are declared. Never write or render them as authenticated.
- The trusted stack is pinned to a full commit id. Never the developer's HEAD.
- Do not change security settings on a developer machine (founder decision AR-2).
