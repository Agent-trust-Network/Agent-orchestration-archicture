# 2. System architecture

Diagrams: [`../architecture/system-diagram.md`](../architecture/system-diagram.md). Component table with paths, sizes
and commits: [`../architecture/component-map.md`](../architecture/component-map.md). The project's own architecture
baseline, interface specification and decision records are in `src/docs/architecture/`, unchanged.

Status labels: **[BASELINE]** in this package; **[UNMERGED]** built on a separate branch, not included;
**[RESEARCH]** prototype off the product path; **[PROPOSED]** no code.

## 1. Design decisions that shape everything

Each is an accepted internal decision record (`src/docs/architecture/adr.md`).

| Decision | Consequence in the code |
|---|---|
| ADR-001: verify and test; do not build a gateway or identity system | The project's own code is the contracts, the verifier, the harness and thin adapters. A2A, MCP and Cedar are integrated through existing SDKs |
| ADR-002: enforcement happens at the resource's own front door | The enforcement point is the MCP server in front of the system of record. The verifier never enforces; it reads afterwards |
| ADR-003: typed criteria against retrieved records; no prose, no name matching | Criteria are typed (`count_equals`, `field_equals`, `record_absent`, ...). The verifier evaluates only those, only on records it retrieved itself. No LLM reads agent text |
| ADR-004: records are bound to a task by the enforcement point, not by the agent | The enforcement point stamps each record with the `grant_id` from the validated token. Identifiers an agent writes are labels only |
| ADR-005: two SDKs in two languages for the first interoperability proof | Python coordinator, TypeScript worker, both on the official A2A SDKs; MCP client and server from different SDKs |
| ADR-006, ADR-010: Cedar behind one function | Policy text is static, permit-only over default deny; any evaluation error is a deny. The Python binding is third-party and its bundled engine is inside a published advisory range; accepted for loopback use only, to be revisited before anything leaves loopback |
| ADR-007: the authorization server is a labelled simulator | It has the shape of OAuth token exchange with narrowing, but it is not a real identity provider |

## 2. Components by area

### Agent execution and A2A communication [BASELINE]

`src/agents/coordinator_py/` and `src/agents/worker_ts/`. A2A 1.0, JSON-RPC binding. The delegation message carries a
`task_id` and a `grant_id` and never a credential; the worker redeems the grant with its own credential. Both agents
are scripted. The worker has fault flags (claim without acting, duplicate, wrong vendor, and so on) that the scenarios
switch on. An LLM-driven agent on this baseline is a blocked ticket (AA-015): it needs a model credential or a model
download, which is a founder decision.

### Task registration [BASELINE, minimal] and [UNMERGED]

On the baseline the requester registers a `TaskIntent` with the verifier's `IntentRegistry`
(`src/verifier/aa_verifier/registry.py`): immutable, hashed, taken only from the requester. The harness plays the
requester. There is no registration service: the registry is an in-memory object the harness creates, and the
harness is also the verifier's operator. A fuller registry of tasks, agents and workflow versions exists in the control plane **[UNMERGED]**.

### Delegated authorization [BASELINE, simulated]

`src/services/authz/`. Grants with permitted actions, constraints (vendor allow-list, amount ceiling), a call budget,
expiry and optional approval. A child grant must be narrower or equal on every dimension. Redemption is by the
grant's delegate only, one live token at a time; it is **not** single-use (re-redemption after the token expires is
allowed while the grant is valid; ticket AA-029 is open, and the internal baseline document and ADR-007 still say
"single-use"). Revocation cascades to children and their tokens.

### Enforcement-point interface [BASELINE]

`src/services/erp_mcp/`. For every call, in order, writing one decision whatever happens (with two documented
exceptions, see the component README): introspect the token; check
audience, window, revocation, approval and budget; build the Cedar request from the grant and the tool arguments and
evaluate; only then write, passing the caller context so the record is stamped. Errors anywhere are a deny.

The enforcement claim the project allows itself (corrected after review, `src/docs/architecture/00-architecture-baseline.md`
section 5): every write to the ERP is checked against the caller's grant and the policy, whichever of the **two**
doors it uses. "The MCP server is the only write path" is false and is not claimed. An agent holding a valid token
can write within its grant without using MCP.

### Independent evidence retrieval and the verification engine [BASELINE]

`src/verifier/`. The verifier reads four things with its own credentials: the system of record's audit API, the
enforcement point's decision log and MCP exchange records, the authorization server's grants and redemptions, and the
A2A task on the worker. `collect.py` is the only caller of a source and applies time, size, depth and shape limits; an
incomplete read can never produce `verified`. `report.py` is the only constructor of a report.

### External agent assurance [UNMERGED]

Verification of an agent the project did not write, against systems it does not control the internals of: a coding
agent working in Gitea, and a CRM (EspoCRM) as a second system of record. Here there is no enforcement point of our
own to stamp records, so attribution falls back to account and time window. That is where the open attribution defect
lives.

### Control plane [UNMERGED]

Registry of tasks and agents; sealed run artifacts; a pinned "trusted stack" (the commit and dependency set that acts
as judge); release gate conditions G0 to G8; promotion and rollback. Human approval at gate G7 is a typed name:
declared, not authenticated.

### Evidence integrity [RESEARCH]

Signed checkpoints and a task manifest over report, evidence, intent and criteria. It does not cover the decision log
or authorization evidence, so a signed manifest over a run with a false `within_authority` would be an authentic
record of a false conclusion. Nothing on the baseline signs anything.

### Read-only interface and Design Lab [UNMERGED interface, PROPOSED API]

A React interface prototype exists in a separate repository on synthetic data and imported run files. The read-only
API it needs has not been started. The control plane's existing server has write routes on its HTML origin, so the
specified API must be a separate listener with no write route.

### Agent performance and discovery [PROPOSED]

"Monitoring and analytics" is one late, demand-dependent backlog row with no design and no code. Agent discovery
does not appear in any internal record; it is an idea only.

## 3. Data flow and trust boundaries

**How the pieces run in the demo and the harness.** Two operating-system processes: the TypeScript worker, and one
Python process that hosts the harness (the requester), the coordinator, both simulators, the enforcement point and
the verifier as threads that talk to each other over loopback HTTP with distinct credentials. Each service has its
own entry point, but the demo does not start them separately. So in what you can run here, the verifier shares an
address space with a party it does not trust, and the harness mints every credential. The trust boundaries below are
boundaries of protocol and credential, not of process or machine.

The table "Who supplies which record" in the system diagram document is the reference. In words:

- The **requester** is trusted for what was asked, and nothing after delegation.
- The **coordinator and worker** are trusted for nothing by the verifier.
- The **authorization server** is relied on for who was granted what and when.
- The **enforcement point and policy engine** are relied on for enforcing policy on the write path and for an honest
  decision log.
- The **system of record** is relied on for a record saying what it says; not for the record being correct in the
  world.
- The **verifier** reports what the records show against the criteria. It does not establish that the work is
  functionally correct.

Since the last fix round on the trunk, the verifier cross-checks the enforcement point's log against records the
enforcement point does not write (the authorization server's counted calls and redemptions) and catches several
inconsistencies that way. It does not remove the reliance: an enforcement point that ignores a refusal and keeps its
log consistent with those records is not detected.

## 4. Assumptions a reviewer should challenge

1. That a real customer system offers a read path independent enough of the agent to count as evidence.
2. That a real enforcement point will stamp records with a task-bound identifier. Where it will not, attribution
   under shared credentials is unsolved (EA-T26).
3. That the authorization conclusion can be grounded in something other than the enforcement point's own log
   (proposed: per-call receipts signed by the authorization server and checked by the system of record, RC-13; not
   started).
4. That typed criteria are expressive enough for real tasks without drifting into prose or an LLM judge.
5. That the simulators behave enough like real systems for results on them to transfer. One trust domain, one
   machine, loopback only.
6. That three separate conclusions without a summary are usable by the person who has to make a decision. No person
   outside the project has used the interface.
