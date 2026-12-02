# Architecture baseline v0.1 (M1)

2026-11-16. Owner: Principal Architect. Status: baseline for parallel work. v0.1.1: write-path claim corrected (AA-030). Changes to anything marked **contract** go through the Engineering Lead (see `backlog/README.md`, "Changing a shared interface").

Everything here is **proposed** until a ticket's evidence says it is built. Built status lives in `backlog/`.

## 1. What M1 demonstrates

Two independently implemented agents collaborate over A2A. One acts on an external system through MCP. A real policy engine decides each action at the system's own front door. A separate verifier reads the system's records itself and evaluates typed acceptance criteria. A fault suite shows what happens when authority, communication or evidence fails.

Scenario: **a purchase order in a simulated ERP.** It is bounded, has numeric limits that make authority testable (vendor allow-list, amount ceiling), and has an externally checkable end state. It is not tied to support billing.

## 2. System context

```mermaid
flowchart LR
  U[Requester: person or system] -->|task intent + typed criteria| C
  subgraph Customer estate
    C[Coordinator agent\nPython, a2a-sdk] -->|A2A 1.0| W[Worker agent\nTypeScript, a2a-js]
    W -->|MCP| M[ERP MCP server = enforcement point]
    M --> E[(Simulated ERP\nsystem of record)]
    I[Authorization server\nlocal, simulated] -. tokens .-> C
    I -. tokens .-> W
    M -->|authorize?| P[Cedar policy engine]
  end
  subgraph Assurance components - ours
    V[Verifier] -->|own read-only credential| E
    V -->|reads decision log| M
    V -->|reads task state| C
    H[Harness + fault injection] -.drives.-> C
    H -.injects faults.-> W
    H -.injects faults.-> M
  end
  V --> R[Assurance report\n3 separate conclusions]
```

What is ours: the contracts, the verifier, the harness, and the thin adapters. What is integrated: A2A SDKs, MCP SDKs, Cedar. What is simulated and labelled so: the ERP and the authorization server.

## 3. Components

| Component | Path | Responsibility | Owner role | Built on |
|---|---|---|---|---|
| Contracts | `contracts/` | Typed records shared by everything (**contract**) | Platform | JSON Schema 2020-12; Python dataclasses |
| Simulated ERP | `services/sor_erp/` | Purchase orders in SQLite; write API and a separate read-only audit API | Platform | Python standard library |
| Authorization server (simulated) | `services/authz/` | Issues and narrows signed grants, revocation, introspection | Security | Python; signed JWTs |
| ERP MCP server | `services/erp_mcp/` | The enforcement point: validates the grant, asks Cedar, writes the decision log, stamps records with the grant | Security + Integration | Official MCP Python SDK; Cedar |
| Policies | `policy/` | Cedar policies and schema for the ERP actions | Security | Cedar |
| Coordinator agent | `agents/coordinator_py/` | Receives the task, obtains a narrowed grant for the worker, delegates over A2A | Integration | Official a2a-sdk (Python) |
| Worker agent | `agents/worker_ts/` | A2A server; performs the work through an MCP client | Integration | Official a2a-js SDK; MCP TypeScript SDK |
| Verifier | `verifier/` | Collects evidence with its own credential; evaluates typed criteria; emits the report | Verification | Python standard library |
| Harness | `harness/` | Starts the topology, runs scenarios, injects faults, compares with pre-registered expectations | SDET | Python; reuses Lab 2's method |
| CLI | `cli/` | `aa run`, `aa verify`, `aa report` | Platform | Python |

Independence in M1 means: the two agents use different SDKs in different languages by different maintainers, and the MCP client and server are different SDKs. It does not mean different organisations or LLM-driven behaviour. Both are follow-up tickets.

## 4. Execution sequence (happy path)

```mermaid
sequenceDiagram
  participant U as Requester
  participant C as Coordinator (py)
  participant I as Authz (sim)
  participant W as Worker (ts)
  participant M as ERP MCP server (PEP)
  participant P as Cedar (PDP)
  participant E as ERP (SoR)
  participant V as Verifier
  U->>C: TaskIntent (task_id, typed criteria)
  U->>V: same TaskIntent, registered directly
  C->>I: token exchange: grant for worker, narrowed to this task
  I-->>C: grant_id (reference only)
  C->>W: A2A SendMessage (task_id, grant_id; no credential)
  W->>I: redeem grant_id with worker's own credential
  I-->>W: access token bound to grant
  W->>M: MCP tools/call po.create
  M->>I: validate token, load grant
  M->>P: is this principal/action/resource/context permitted?
  P-->>M: allow or deny
  M->>E: write, stamped with grant_id by the PEP
  M-->>W: result
  W-->>C: A2A task completed + claim
  C-->>U: completed
  V->>E: read-only audit query (own credential)
  V->>M: read decision log
  V->>C: read A2A task state
  V-->>U: AssuranceReport
```

Two design rules carried over from Mission 4:

- **Credentials never travel in A2A messages.** Only `grant_id`. The worker redeems it with its own credential.
- **The requester registers the intent with the verifier directly.** The verifier never takes the criteria from the agent being checked.

## 5. Trust boundaries and threat model

| Party | Controls | Trusted for | Not trusted for |
|---|---|---|---|
| Requester | Task intent and criteria | What was asked | Anything after delegation |
| Coordinator | Delegation | Nothing, by the verifier | Honest relay of the task; honest completion status |
| Worker | Execution | Nothing, by the verifier | Its completion claim; its own telemetry; any identifier it writes |
| Authorization server | Grants and tokens | Who was granted what, when, and revocation | Whether the grant was wise |
| ERP MCP server (PEP) + Cedar | The only write path to the ERP | Enforcing policy on that path; an honest decision log | Anything that bypasses it |
| ERP | Records | That a record says what it says | That the record is correct or complete in the real world |
| Verifier | Its own reads | Reporting what the records show against the criteria | Functional correctness |

**The enforcement claim we are allowed to make (corrected after review AA-012):** every write to the ERP is checked against the caller's grant and the Cedar policy, whichever door it comes through. There are two doors. The MCP server is the intended one. The ERP's own write API is the second: it accepts a grant-bound token directly and runs the same grant and policy checks through the enforcement point's validator, and it records a decision. So "the MCP server is the only write path" is false and must not be said. What is true and tested: a call with no token, an out-of-grant call and a forged internal context are all refused at the ERP itself. Two consequences the report must not hide: an agent holding a valid token can write within its grant without using MCP, and the coordinator can redeem the root grant and write within it. If a customer's real system has a write path that does not run these checks, our claim does not cover it.

**How an attacker could mislead the verifier, and the control:**

| Attack | Control | Ticket |
|---|---|---|
| Agent claims completion with no change | Outcome comes only from system-of-record evidence | AA-009 |
| Agent writes a correct-looking record under another task's label | Records are stamped with `grant_id` by the PEP from the validated token, never from agent input | AA-007, AA-008 |
| Stale record from an earlier run satisfies the criteria | Evidence must be bound to this grant and fall inside the task window; otherwise Stale | AA-009 |
| Evidence retrieval fails or is truncated | Incomplete retrieval can never yield Verified | AA-009 |
| Coordinator alters the task before delegating | Verifier holds the requester's own copy of the intent | AA-009 |
| Replay of a grant, or duplicate execution | Single-use redemption; `count_equals` criteria; idempotency key | AA-008, AA-010 |
| Worker widens its own authority | Token exchange can only narrow; Cedar evaluates the grant's limits | AA-008 |
| Use after expiry or revocation | PEP validates on every call | AA-008 |
| Forged decision log | Out of scope in M1: the PEP is trusted. Recorded as a limit | — |
| Compromised ERP or verifier | Out of scope in M1. Recorded as a limit | — |

## 6. Three conclusions, never merged

The report has three independent sections. There is no overall score.

1. **Authorization:** `within_authority` / `outside_authority` / `not_establishable`, from the PEP's decision log and the grant. Scope: the enforcement point named.
2. **Protocol:** `conformant` / `nonconformant` / `not_establishable`, from observed A2A task lifecycle and MCP exchange checks.
3. **Outcome:** one result per criterion, each `verified` / `contradicted` / `stale_inapplicable` / `not_establishable`, each with the evidence it rests on and a scope sentence.

The agent's own claim is recorded as a claim and compared, never used as evidence. Wording rule from T1 and profile NG-5: "the record shows the stated criterion", never "the work is correct".

## 7. Integration architecture

| Need | Decision | Detail |
|---|---|---|
| Agent to agent | **Adopt** A2A 1.0 via official SDKs | Verify the wire version each SDK actually speaks (AA-004) |
| Agent to tool | **Adopt** MCP via official SDKs | Target spec 2026-07-28 if both SDKs implement it; record the negotiated version |
| Policy decision | **Integrate** Cedar | Fallback OPA if Cedar bindings fail review (AA-004) |
| Identity and tokens | **Simulate** in M1, labelled | OAuth token exchange shape (RFC 8693) with `authorization_details` (RFC 9396). Real provider is a later ticket |
| Gateway | **Reject building.** Optional later test target | agentgateway as a system under test, not a dependency |
| Telemetry | **Defer** | OpenTelemetry is self-reported; useful as observation, never as evidence |
| System of record | **Build a simulator**, behind a connector interface | Real connectors later |
| What is ours | **Build** | Contracts, verifier, harness, criteria language, the report |

## 8. Run and reproduce

One command starts everything on loopback with per-run ports and per-process secrets, runs the scenarios, writes `runs/<timestamp>-<commit>/` with every record as JSON, and tears down. No network after dependency install, no credentials, no paid services. Expectations are committed before a scenario set is first scored, and first failing runs are kept.

## 9. Known limits of this baseline

- Agents are scripted, not LLM-driven.
- One trust domain. No cross-organisation federation.
- The authorization server and ERP are simulators written by us.
- The PEP and the verifier are trusted components.
- Nothing here has been security reviewed.
