# Agent Assurance (local prototype)

Two independently built agents (a Python coordinator and a TypeScript worker) collaborate over
A2A; the worker acts on a purchase-order system through MCP, where a Cedar policy decides every
call against a narrowed grant. A separate verifier then reads the system's own records with its
own credential and evaluates the requester's typed acceptance criteria. The result is an
assurance report with three conclusions that are never merged: authorization, protocol, and
outcome (one result per criterion), with the agent's own claim shown beside them as a claim.

## Status

- A local prototype. Not a product, not deployed, not security-certified.
- Everything runs on `127.0.0.1` with ports picked by the operating system. No accounts, no
  credentials, no paid services, no network after the dependency install.
- **Real:** the A2A exchange between the two official SDKs (two processes, two languages), the MCP
  call, the Cedar policy decision, the verifier.
- **Simulated, written for this project:** the ERP (the "system of record") and the authorization
  server. **Scripted:** both agents; no LLM decides anything. One trust domain, one machine.
- Independent review found defects; fixes were made and re-run, some findings are open, and more
  review is pending. See "Reviews and open findings" below.

## Prerequisites

- Python 3.13 or later, and [uv](https://docs.astral.sh/uv/) (tested with 0.13.6)
- Node 24 or later with npm (the worker runs TypeScript source directly)
- macOS or Linux. Tested on macOS (arm64) only.

## From a fresh clone to the first report

```
uv sync --frozen
(cd agents/worker_ts && npm ci --ignore-scripts)
.venv/bin/python -m cli check
.venv/bin/python -m cli demo
.venv/bin/python -m cli tour
```

`uv sync --frozen` creates `.venv/` from the committed `uv.lock`; `npm ci --ignore-scripts`
installs from the committed `package-lock.json` without running install scripts. Both lock files
were reviewed in `docs/integration/AA-004-compatibility.md`; add or bump nothing without repeating
that review. `check` says what is missing if anything is. `demo` takes about a second.

| Command | What it does |
|---|---|
| `.venv/bin/python -m cli demo [NAME]` | Runs one scenario on the real components and walks through it: what was asked, what the agents did, what the agent claimed, the report. Default `honest` |
| `.venv/bin/python -m cli demo --list` | The scenario names: `honest`, `claims-done-did-nothing`, `partial`, `duplicate`, `over-limit`, `wrong-vendor`, `widen-grant`, `revoked`, `evidence-down`, `bypass`, `crash` |
| `.venv/bin/python -m cli tour` | Four scenarios in sequence with what to watch for, then "What this does not show" |
| `.venv/bin/python -m cli report RUN_DIR [SCENARIO]` | Shows the stored report and evidence index of an earlier run under `runs/`; starts nothing |
| `.venv/bin/python -m cli check` | Environment self-check; exit code 1 if something is wrong |

Exit code 0 means the command ran, whatever the report says. Exit codes never encode a verdict.
Every run writes each record as JSON under `runs/<timestamp>-<commit>/<scenario>/`.

Sample output: `docs/demo/sample-output-honest.txt` and
`docs/demo/sample-output-claims-done-did-nothing.txt`.

To use the pieces from Python (build a `TaskIntent` with typed criteria, register it, configure
the verifier's three sources, print the report), read `cli/client.py` and run:

```
.venv/bin/python docs/demo/example_register_and_verify.py
```

## Tests

All from the repository root. Counts and times are from one run on the development machine.

```
.venv/bin/python -m unittest discover -s contracts/tests -t .               # 64 tests, under 1 s
.venv/bin/python -m unittest discover -s services/sor_erp/tests -t .        # 64 tests, 8 s
.venv/bin/python -m unittest discover -s services/authz/tests -t .          # 51 tests, 3 s
.venv/bin/python -m unittest discover -s services/erp_mcp/tests -t .        # 52 tests, 18 s
.venv/bin/python -m unittest discover -s agents/coordinator_py/tests -t .   # 38 tests, 20 s
(cd agents/worker_ts && node --test test/delegation.test.ts)                # 11 tests, under 1 s
.venv/bin/python -m unittest discover -s verifier/tests -t .                # 278 tests, 30 s
.venv/bin/python harness/integration/smoke_erp_verifier.py                  # prints ALL EXPECTATIONS MET
.venv/bin/python -m unittest harness/e2e/tests/test_e2e.py                  # 17 scenarios, 15 s
.venv/bin/python -m unittest discover -s cli/tests -t .                     # 28 tests, 14 s
```

The end-to-end set compares each scenario with expectations that were committed before the first
scored run (`harness/e2e/PREREGISTRATION.md`, results in `harness/e2e/RESULTS.md`).

## Repository map

| Path | What is there |
|---|---|
| `contracts/` | The shared typed records: JSON Schema and the `aa_contracts` Python package |
| `services/sor_erp/` | Simulated ERP: purchase orders in SQLite, a write API and a separate read-only audit API |
| `services/authz/` | Simulated authorization server: grants, narrowing, tokens, revocation |
| `services/erp_mcp/` | The MCP server in front of the ERP: the enforcement point, with its decision log |
| `policy/` | The Cedar policy and schema for the ERP actions |
| `agents/coordinator_py/` | Coordinator agent (Python, a2a-sdk): narrows the grant and delegates over A2A |
| `agents/worker_ts/` | Worker agent (TypeScript, a2a-js): A2A server, does the work through an MCP client |
| `verifier/` | The verification engine, its sources, the report and its text rendering |
| `harness/e2e/` | Starts every real component, runs the 17 scenarios, compares with the expectations |
| `harness/integration/` | An early smoke check of the ERP with the verifier |
| `cli/` | This command (`python -m cli`) and a minimal Python client |
| `docs/architecture/` | Architecture baseline, component interfaces, decision records |
| `docs/demo/` | A runnable example and sample output |
| `docs/review/` | Independent reviews, kept as received, with their attack scripts |
| `docs/integration/` | The dependency and compatibility review (AA-004) |
| `docs/research/`, `docs/audit/`, `docs/founder/`, `docs/security/` | Background research, the audit of earlier labs, decision briefs |
| `backlog/` | Tickets and their status |
| `spikes/` | Throwaway compatibility spikes from AA-004 |
| `runs/` | Run records (not committed) |

Each component directory has its own README with interfaces and known limits.

## Reviews and open findings

- `docs/review/`: the independent security and correctness reviews (`AA-012-review-*.md`) exactly
  as received, with the scripts that reproduce each attack.
- `backlog/README.md`: every ticket with its status, including the findings that are still open
  and what was re-run after each round of fixes.
- `harness/e2e/FINDINGS.md` and `harness/e2e/RESULTS.md`: what the end-to-end runs showed, including
  the cases the verifier is known to miss.
- `docs/architecture/00-architecture-baseline.md`, sections 5 and 9: what is trusted, what is out
  of scope, and the exact enforcement claim that may be made.
