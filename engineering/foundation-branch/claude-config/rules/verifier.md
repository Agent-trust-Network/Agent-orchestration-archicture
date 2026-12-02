---
paths:
  - "verifier/**"
  - "external_assurance/**"
  - "assurance_slice/**"
---
# Verifier code

`external_assurance/` and `assurance_slice/` are on `ea/*`, `rc/*` and `cp/*`, not yet on `main`.

- Security-sensitive by definition. No change without a ticket, pre-registered expectations and a separate reviewer.
- A read that is missing, partial, truncated, failed or timed out gives `not_establishable`. Never a pass, never a fail.
- Evaluate only records this code retrieved itself with its own credential. Text or ids written by an agent are labels.
- A new conclusion input must say whose record it is and who could forge it; put that in the report limits.
- A report-field or reason-code change must name its consumers in the ticket: evidence-integrity manifest, Design Lab contract, release gate.
- Run before proposing a merge: verifier tests, `harness/adversarial/run_adversarial.py`, the e2e test, and on `rc/*` the 45-case regression (`python harness/aa055_recon/regression/run_regression.py`). No mismatch beyond those already recorded (`harness/adversarial/LEAD-NOTES.md` lists the seven on `main`), or a new pre-registered expectation file by someone else.
