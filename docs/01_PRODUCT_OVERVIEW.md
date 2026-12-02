# 1. Product overview

## The claim we are testing

When an organization delegates work to an AI agent, it needs three questions answered from records the agent does not
control:

1. **Outcome.** Did the end state the requester asked for actually come about?
2. **Authorization.** Was every action the agent took inside the authority it was given for this task?
3. **Attribution.** Do the records that answer 1 and 2 belong to this task and this agent, or to something else that
   used the same credential?

And a fourth that matters as much as the answers: **what could not be established**, said out loud, so that missing
evidence is never read as success.

An agent's completion message, its trace, and an orchestrator's status field are all written by the party being
checked. Agent Assurance treats them as claims. It shows them next to the evidence and never uses them as evidence.

## What the product is meant to be

A component that sits beside existing agent platforms, identity providers and systems of record. It registers a task
with typed acceptance criteria, reads the relevant systems itself after the agent has acted, and produces a scoped
report.

What it deliberately is not (internal decision record ADR-001, in `src/docs/architecture/adr.md`): not a gateway, not
an identity provider, not an orchestrator, not a tracing store, not an LLM judge, and not a trust score. Those exist
as products already. The project integrates them or uses them as systems under test.

## What a report looks like

Three conclusions, never merged, with fixed vocabularies (`src/contracts/aa_contracts/enums.py`):

| Section | Values | Rests on |
|---|---|---|
| Authorization | `within_authority`, `outside_authority`, `not_establishable` | The enforcement point's decision log and the grants read from the authorization server |
| Protocol | `conformant`, `nonconformant`, `not_establishable` | The verifier's own observation of the A2A task and the MCP exchange records |
| Outcome, per criterion | `verified`, `contradicted`, `stale_inapplicable`, `not_establishable` | Records the verifier read from the system of record with its own credential |

Then the agent's claim, labelled as a claim, with whether it is consistent with the outcome results. Then a list of
limits. `examples/reports/` has four real outputs produced from this package.

There is no overall verdict. The reasoning: a single mark invites a reader to trust a report whose authorization
section is unknown because its outcome section is green.

## Who it is for (unvalidated)

The current working assumption for a first user is an engineer or release owner who lets coding agents change
repositories and wants to know whether the agent made the required change, stayed within authority, and whether the
evidence supports a release decision.

**This has not been validated.** There are no customers, no interviews that confirm the buyer or the job, and no
pilot. One internal study on nine real pull requests is evidence against the simplest version of the idea: the facts
that decided anything were already visible on the pull request page, and nothing showed that a report changed a
reviewer's decision. A serious reviewer should treat product-market fit as an open question, not as a settled
premise. `docs/07_PRODUCT_ROADMAP.md` says how the roadmap is ordered around that.

## What exists today, in one paragraph

A local prototype of the full loop on simulators (in this package), which went through five rounds of adversarial
review by separate AI sessions with the attack scripts kept (the last round examined a commit before the final four
sets of changes (the round-5 fixes, a second expectation set, the adversarial pack and the last two verifier fixes),
which are unreviewed; see `05`); further components on unmerged branches (a control
plane, external-agent verifiers, an interface prototype); research prototypes for evidence integrity; and an
engineering process built around pre-registered expectations and separate reviewers. The largest open problems are
correctness problems in what a report is allowed to say, not missing features. They are listed in
`docs/06_OPEN_ENGINEERING_CHALLENGES.md`.

## How this was built

The code was written by AI coding agents (Claude Code sessions in defined roles) directed by one founder; the
project's operating model says so in as many words (`engineering/foundation-branch/docs/engineering/OPERATING_MODEL.md`).
The trunk in this package is 35 commits dated 2026-11-16 and 2026-11-17; the other lines were built between then and
2026-12-02. That is a fact a reviewer should weigh. `docs/04_ENGINEERING_STANDARDS.md` describes the controls used
and where they failed.
