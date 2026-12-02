# Agent Assurance: engineering review package

A curated, private package for an engineer who is deciding whether this project is worth their time. It contains
real implementation code, the tests that go with it, a demo that runs on a laptop, and a plain account of what is
unfinished. It is **not** the complete internal repository, and it is not a product.

> Shared in confidence for evaluation only. See [`LICENSE_AND_USE.md`](LICENSE_AND_USE.md).

## What Agent Assurance is

A provider-neutral system for independently evaluating what an AI agent did, whether its actions were authorized, and
what the available evidence establishes.

The core principle: **an agent's claim that it completed a task is not proof that the task was completed.** An agent
that reports "done" may have done nothing, done part of the work, done it twice, done it outside its authority, or
done it in a way no record can confirm. The agent's own telemetry and status messages are written by the party being
checked, so they cannot settle the question.

## The problem

Agents now take real actions in software and business systems: they write records, open pull requests, call tools.
The organization that delegated the work needs to know what happened from records the agent does not control, and it
needs the answer to stay honest when those records are missing or incomplete.

## The approach

1. **Register the task.** The requester registers a task intent with typed acceptance criteria directly with the
   verifier. The agent never supplies the criteria it is judged against.
2. **Observe the agent.** The agent's activity and its completion claim are recorded as claims.
3. **Retrieve evidence independently.** The verifier reads the system of record, the enforcement point's decision
   log and the authorization server's grants itself, with its own read-only credentials.
4. **Evaluate outcome and authorization separately.** A report has three conclusions that are never merged:
   authorization, protocol, and outcome (one result per criterion). There is no overall score.
5. **Preserve uncertainty.** A missing, partial or failed read gives `not_establishable`, never a pass and never a
   fail.
6. **Produce an inspectable report.** Every conclusion names the evidence it rests on and a list of limits that says
   what the report does not show.

## Current stage: a developing prototype

| | |
|---|---|
| **Working, in this package** | The M1 vertical slice: two agents built on different SDKs (Python and TypeScript) collaborate over A2A; the worker acts on a simulated purchase-order system through MCP; a Cedar policy decides every call against a narrowed grant; a separate verifier reads the records itself and produces the three-part report. It runs on loopback with no accounts, no model and no paid service. |
| **Built, but on unmerged branches and not in this package** | A control plane with sealed run artifacts and a release gate; black-box verification of an external coding agent against a Git host and a CRM; a 45-case authorization regression suite; a React interface on synthetic data. |
| **Research only** | Signed checkpoints and manifests for evidence integrity; a lab that uses an external agent workflow system as a source of workloads. |
| **Not started** | A read-only API, authenticated approvals, multi-tenant operation, any deployment. |
| **Not demonstrated** | Use by a customer or by any person outside the project; verification of an LLM-driven agent on the reviewed baseline (the agents in this package are scripted); correct task attribution when several tasks share one credential; an authorization conclusion that does not depend on the enforcement point's own log. |

Nothing has been deployed. No human has security-reviewed any of it: every "independent review" in this package was
done by a separate AI model session with its own brief. The baseline has two known red test suites. All of this is
set out in [`docs/05_TECHNICAL_MATURITY.md`](docs/05_TECHNICAL_MATURITY.md).

## Where to look

| If you want | Go to |
|---|---|
| A 10-minute product and architecture picture | [`docs/01_PRODUCT_OVERVIEW.md`](docs/01_PRODUCT_OVERVIEW.md), [`architecture/system-diagram.md`](architecture/system-diagram.md) |
| What is built, where, and at which commit | [`docs/03_IMPLEMENTED_CAPABILITIES.md`](docs/03_IMPLEMENTED_CAPABILITIES.md), [`architecture/component-map.md`](architecture/component-map.md) |
| The code | [`src/`](src/): start with `src/verifier/aa_verifier/` and `src/services/erp_mcp/` |
| The tests | Next to each component (`src/*/tests/`), plus `src/harness/` for end-to-end and adversarial packs |
| How the work is done, including how AI coding agents are used | [`docs/04_ENGINEERING_STANDARDS.md`](docs/04_ENGINEERING_STANDARDS.md), [`engineering/foundation-branch/`](engineering/foundation-branch/) |
| What is weak or broken | [`docs/05_TECHNICAL_MATURITY.md`](docs/05_TECHNICAL_MATURITY.md), [`docs/06_OPEN_ENGINEERING_CHALLENGES.md`](docs/06_OPEN_ENGINEERING_CHALLENGES.md) |
| The adversarial reviews, as received, with attack scripts | `src/docs/review/` |
| Where the product is meant to go | [`docs/07_PRODUCT_ROADMAP.md`](docs/07_PRODUCT_ROADMAP.md) |
| What a partner would work on | [`docs/08_ENGINEERING_PARTNER_OPPORTUNITY.md`](docs/08_ENGINEERING_PARTNER_OPPORTUNITY.md) |
| A structured way to review this | [`docs/09_DUE_DILIGENCE_GUIDE.md`](docs/09_DUE_DILIGENCE_GUIDE.md) |
| Where every file came from and what was left out | [`docs/10_SOURCE_PROVENANCE.md`](docs/10_SOURCE_PROVENANCE.md), [`REVIEW_PACKAGE_MANIFEST.md`](REVIEW_PACKAGE_MANIFEST.md) |

Layout note: `src/` is a filtered copy of the internal trunk with its paths unchanged, so the tests sit beside the
code they test (`src/verifier/tests/`, and so on) instead of in a top-level `tests/` folder. Moving them would have
meant editing imports in reviewed code.

## Getting started

Needs Python 3.13 or later, [uv](https://docs.astral.sh/uv/), and Node 24 or later with npm. Linux or macOS. The
network is used only to install the pinned dependencies.

```
scripts/setup.sh          # installs from the lock files, then runs the environment self-check
scripts/demo.sh           # two scenarios: an honest run, and an agent that claims "done" and did nothing
scripts/verify-fast.sh    # the suites that finish in about 80 seconds in total; a partial check
```

More scenarios (`over-limit`, `wrong-vendor`, `widen-grant`, `revoked`, `evidence-down`, `bypass`, `crash`,
`partial`, `duplicate`):

```
cd src && .venv/bin/python -m cli demo --list
cd src && .venv/bin/python -m cli tour
```

What to expect, as run on 2026-12-02 from a fresh copy of this package (Linux x86_64, Python 3.13.18, uv 0.11.32,
Node 24.22.3):

- `scripts/demo.sh` exits 0 and prints two reports. In the second, the agent's claim is `completed`, the outcome
  section shows `contradicted` for the order count, and authorization is `not_establishable`.
- `scripts/setup.sh` exits 0. `npm ci` prints "1 critical severity vulnerability": `cross-spawn` 7.0.6, a
  transitive dependency of the MCP client. It has not been assessed by the project; see `docs/05` section 6.
  The script sets `UV_PYTHON_DOWNLOADS=never`, so it uses a Python 3.13 you already have and fails if there is none.
- `scripts/verify-fast.sh` **exits 1 on the machine used here**. Contracts 64, authorization server 51, CLI 31,
  worker 29, end to end 4 and the smoke check pass. The system-of-record suite runs 73 tests, and 1 to 3 of its
  three concurrency tests failed on every run here (3 in the assembling run; 1, 3, 2, 2, 1, 2, 3 in the reviewer's
  seven runs). It is a known defect in the simulator's listener (ticket ENG-01) that depends on the kernel's listen
  queue, so on another machine those tests may pass and the script then exits 0. The adversarial pack exits 1 by
  design: it reports the false acceptances that are documented limits.
- The end-to-end test creates `src/harness/e2e/first-run/` the first time you run it. That directory is **your**
  run, not the internal kept first run (which is not in this package). It is ignored by git.
- Three slow suites are not in the fast script. Commands and recorded results are in
  [`docs/05_TECHNICAL_MATURITY.md`](docs/05_TECHNICAL_MATURITY.md).

The complete product cannot be run from this package. What runs here is the M1 slice on simulators. The control
plane, the external-agent verifiers and the interface are described, with their commit identifiers, but are not
included.

`src/README.md` is the internal trunk's own README, kept unchanged. Its test counts **and times** are out of date
(three of the commands it lists as taking 18 to 30 seconds now take 20 to 75 minutes), and so are some counts in the
component READMEs. The numbers above and in `docs/05` are the current ones.
