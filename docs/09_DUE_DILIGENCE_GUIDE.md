# 9. Due diligence guide

A structure for your review. Use as much or as little as is useful. **You are not asked to write code or do any
implementation work.** Opinions, questions and disagreements are what is wanted, and "I would not join, because ..."
is a useful answer.

## Suggested path (about two to three hours)

1. `README.md`, then `architecture/system-diagram.md` (15 min).
2. Run `scripts/setup.sh`, `scripts/demo.sh`, `scripts/verify-fast.sh`. Read one report in full, including its
   `LIMITS` block (20 min).
3. Read code: `src/verifier/aa_verifier/outcome.py`, `authorization.py`, `collect.py`; then
   `src/services/erp_mcp/` (the enforcement path); then one test file named for a review finding, such as
   `src/verifier/tests/test_aa057_058.py` (45 min).
4. Read one adversarial review as received, `src/docs/review/AA-012-review-04.md`, and skim one of its scripts
   (20 min).
5. `docs/05_TECHNICAL_MATURITY.md` and `docs/06_OPEN_ENGINEERING_CHALLENGES.md` (25 min).
6. `docs/04_ENGINEERING_STANDARDS.md` and one agent role file under
   `engineering/foundation-branch/claude-config/agents/` (15 min).

## Things worth trying to break

- Find a scenario where the report says `verified` or `within_authority` and you believe it should not. The known
  ones are in `src/harness/adversarial/RESULTS.md`.
- Check whether any claim in this package's documents is not supported by the code or the test output.
- Run a suite and compare the count with `docs/05`.

## Questions

For each, a short answer is enough. Space for notes follows each question.

**1. Does the architecture make sense?** In particular: three separate conclusions with no overall verdict;
enforcement at the resource's own door; the verifier reading everything itself.

> Notes:

**2. Which existing components are technically sound?**

> Notes:

**3. Which components would you refactor or replace?** Consider the standard-library HTTP servers, the simulators,
the size of `protocol.py` and `authorization.py`, the harness.

> Notes:

**4. Where are the biggest trust-boundary risks?** Compare your list with `docs/06`. What is missing from ours?

> Notes:

**5. What evidence would you need before using this with customers?**

> Notes:

**6. Which technical debt should be fixed first?**

> Notes:

**7. Is the current engineering process sustainable?** One founder, AI agents in roles, AI reviewers, many decision
gates. What would you keep, and what would you change on day one?

> Notes:

**8. How would you prioritize the next 30 days?** `docs/08` has a proposal; say where you disagree.

> Notes:

**9. What would you build to demonstrate the first integrated product?**

> Notes:

**10. What additional technical information would you need before deciding whether to join?** Parts of the internal
repository are not in this package (`docs/10_SOURCE_PROVENANCE.md` lists them). Say which you would want to see.

> Notes:

## Overall

| | |
|---|---|
| Strongest part of the work | |
| Weakest part of the work | |
| The claim in this package you trust least | |
| Would you want a follow-up conversation? | |
| Anything else | |

## How to send comments

Whichever is easiest: reply to the founder directly, or open an issue in this repository if the founder has enabled
issues for you. Please do not copy the contents elsewhere.
