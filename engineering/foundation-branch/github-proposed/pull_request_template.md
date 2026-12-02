## Ticket and problem
<!-- Ticket id, the user problem, the behaviour requested. -->

## Scope
<!-- What changed and why. What is deliberately out of scope. -->

## Trust boundary, contract and consumers
<!-- Security-sensitive? (trust boundary, criteria semantics, approvals, signing, permissions, gate, report fields)
     Schema or report-field changes, their version class, and each consumer told. "None" if none. -->

## Evidence
<!-- Commit tested. Each command with exit code and counts. Path to raw logs. Paste the verify.sh summary. -->

## Negative and adversarial cases
<!-- Which were written first, the first failing output, and which apply but are untested. -->

## Review
<!-- Reviewer (not the implementer), review file, commit reviewed. Model reviewers are named as such. -->

## Not tested, limits, open decisions
<!-- Be specific. "Nothing" is rarely true. -->

## Checklist
- [ ] Full `tools/quality/verify.sh` reads `0 failed, 0 not run` at the commit above with `AA_BASE` set to the target branch. If not: each failing test is named with its ticket, and the founder decides
- [ ] No locked expectation, kept run or committed review changed; manifest and lint-baseline changes explained
- [ ] No change under `tools/quality/` or `.github/`, or it is called out for the founder
- [ ] No new dependency, or the AA-004 review was repeated and linked
- [ ] Ticket, backlog row, `CURRENT_STATE.md` and ADRs updated
- [ ] Nothing here is described as approved, verified by a human, or production-ready unless that is literally true
