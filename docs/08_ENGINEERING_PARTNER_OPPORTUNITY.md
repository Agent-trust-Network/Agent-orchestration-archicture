# 8. Engineering partner opportunity

This describes the technical work, so that both sides can judge fit. It makes no statement about compensation,
ownership, equity, titles or the form of any working relationship. Those are a separate conversation with the
founder, and nothing here is an offer.

## The situation, plainly

One founder has driven AI coding agents to build a prototype and a testing discipline around a specific idea. What
exists is strong on adversarial testing of the core logic and weak on everything a second experienced engineer would
normally bring: integration, a trunk that stays green, real CI, production architecture, review by a person, and
judgement about what to cut.

The most valuable thing a partner would add is not more code. It is human engineering judgement over a codebase that
has so far only been reviewed by models.

## Where a skilled engineer would make the most difference

| Area | What is there | What is needed |
|---|---|---|
| **Trunk, CI and release engineering** | A red baseline, five unmerged lines, gates that reviews showed are bypassable, a CI workflow that has never run | One trunk, a green suite, CI that runs somewhere a change cannot edit, protected branches, a test suite split into fast and slow tiers |
| **Verification core** | A tested verifier with a clear rule set and known limits | Authorization evidence that does not rest on the enforcement point's word; a design for attribution under shared credentials; completeness guarantees for real APIs |
| **Security and threat modeling** | Per-workstream threat tables, adversarial packs, AI reviews | A human-led threat model; isolation of untrusted code; credential handling; key custody for evidence integrity |
| **Backend and API** | Standard-library HTTP servers, SQLite, run directories | A read-only versioned API on a separate origin; persistence; a service shape that could be deployed |
| **System-of-record integrations** | A simulator on the baseline; a Git host and a CRM in labs that no longer exist | A reproducible lab; one real connector done properly, with its limits stated |
| **Test automation** | Hand-written negative cases and pre-registered packs | Property-based and fuzz testing of the verifier; coverage; performance baselines that do not depend on wall-clock limits |
| **Production architecture** | None | Tenancy, authentication of people and approvals, operations, observability |
| **Agent evaluation and reliability analytics** | A roadmap row | A view on whether aggregated reports are a product, once single reports are trustworthy |
| **The first end-to-end usable product** | The pieces, on different branches | One path a real person can try |

## The challenges to expect

- Two core problems are design problems with no agreed answer (`06`, items 1 and 2).
- The codebase was written by AI agents at speed. Expect uneven quality: careful, heavily tested logic next to long
  functions, suppressed lint findings and duplicated helpers.
- A large volume of internal reports. Finding the current truth takes effort; the internal state inventory exists
  because of that.
- A process with many decision gates held by one person.
- No users. Part of the work is finding out whether the product should exist in this form.

## A proposed first 30 days

**A proposal for discussion, not a plan anyone has committed to and not a request for work.** It assumes a partner
who has agreed terms with the founder and has access to the internal repository.

| Week | Focus | Outcome |
|---|---|---|
| 1 | Read and run. Reproduce the baseline on your own machine; read the verifier and the enforcement point; read review rounds 4 and 5; walk the unmerged lines with the founder | Your own written assessment: what you would keep, refactor or replace. Disagreements with this package's claims |
| 2 | Make the trunk trustworthy. Land the one-line listener fix; settle the wall-clock test; split fast and slow suites; get CI to run for the first time on a protected branch | A green baseline that a change cannot fake |
| 3 | Correct what the report says. Review and land the authorization wording fix; write the threat model for authorization evidence by hand; decide, with the founder, what `within_authority` may rest on in a first version | Reports that do not overstate; a decision record |
| 4 | Choose the first integrated slice. Decide the smallest end-to-end path worth showing a real person, what to cut from Milestone A, and the attribution rule it will use (including "not establishable" as an acceptable answer) | A one-page plan for the next 60 days with explicit non-goals |

What this proposal deliberately leaves out: new features, signing, the interface, more integrations.

## What would make this a poor fit

If you are looking for a product with users, a team, or a codebase a human has already reviewed, this is not that
yet. If the hard problems in `06` do not interest you, the rest is ordinary engineering that will not be enough on
its own.
