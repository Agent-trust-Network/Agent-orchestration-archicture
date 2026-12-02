# System diagram

Status labels used everywhere in this package:

| Label | Meaning |
|---|---|
| **[BASELINE]** | Implemented on the reviewed source baseline (internal trunk commit `342ed83`) and included under `src/` |
| **[UNMERGED]** | Implemented on a separate branch that has not been merged to the trunk. Not included in this package |
| **[RESEARCH]** | Research prototype, not on the product path. Not included |
| **[PROPOSED]** | Designed or specified only. No code |

Mermaid diagrams render on GitHub. Solid boxes are in this package; dashed boxes are not.

## 1. What runs in this package [BASELINE]

Everything below runs on one machine, on `127.0.0.1`. In the demo and the harness there are **two processes**: the
TypeScript worker, and one Python process that hosts the harness (the requester), the coordinator, both simulators,
the enforcement point and the verifier as threads that talk over loopback HTTP with distinct credentials. Each
service has its own entry point, but the demo does not start them separately, and the harness mints every credential.
The system of record and the authorization server are simulators written for the project. The two agents are
scripted: no model decides anything.

```mermaid
flowchart LR
  R[Requester<br/>played by the harness] -->|task parameters, task_id, root grant id<br/>not the criteria| C
  R -->|TaskIntent + typed criteria,<br/>registered directly| V
  R -. root grant .-> AS

  subgraph EST[Delegating organization's estate: simulated]
    C[Coordinator agent<br/>Python, a2a-sdk] -->|A2A 1.0: task_id + grant_id,<br/>never a credential| W[Worker agent<br/>TypeScript, a2a-js]
    W -->|MCP tools/call<br/>Bearer token bound to grant| M[ERP MCP server<br/>= enforcement point]
    M -->|is this permitted?| P[Cedar policy engine]
    M -->|write, stamped with grant_id<br/>by the enforcement point| E[(Simulated ERP<br/>system of record)]
    AS[Authorization server<br/>simulated] -. narrowed grant .-> C
    AS -. token on redemption .-> W
    M -->|introspect token, count call| AS
    W -.->|second door: direct ERP write API,<br/>same grant and policy checks, logged| E
  end

  subgraph AA[Agent Assurance]
    V[Verifier]
  end

  V ==>|read-only audit API,<br/>own credential| E
  V ==>|decision log + MCP exchange records,<br/>own credential| M
  V ==>|grants and redemptions,<br/>own credential| AS
  V ==>|GetTask, read-only observer| W
  V --> REP[Assurance report<br/>authorization / protocol / outcome per criterion<br/>+ the agent's claim, labelled as a claim<br/>+ limits]
```

Thick arrows are the verifier's own reads. Nothing flows from an agent into the verifier except through those reads.
The dashed arrow from the worker to the ERP is the second write path: a token-holding agent can write within its
grant without using MCP, and the same checks run there. The coordinator never receives the acceptance criteria.

## 2. Trust boundaries in that picture

```mermaid
flowchart TB
  subgraph UNTRUSTED[Not trusted by the verifier for anything]
    C2[Coordinator]
    W2[Worker]
  end
  subgraph RELIED[Relied on, and named as a limit in every report]
    AS2[Authorization server:<br/>who was granted what, when]
    M2[Enforcement point + policy engine:<br/>honest decision log]
    E2[System of record:<br/>a record says what it says]
  end
  subgraph OURS[Agent Assurance]
    V2[Verifier: reports what the records show]
  end
  UNTRUSTED -. claims only .-> V2
  RELIED == records read by the verifier ==> V2
```

The second box is the important one. The verifier does not trust the agents, but in this baseline it **does** rely on
an honest enforcement point, authorization server and system of record. A compromised enforcement point that keeps
its own log consistent is not detected. That is the largest open correctness item in the project
(`docs/06_OPEN_ENGINEERING_CHALLENGES.md`, item 1).

## 3. Happy-path sequence [BASELINE]

```mermaid
sequenceDiagram
  participant U as Requester
  participant C as Coordinator (py)
  participant I as Authz (sim)
  participant W as Worker (ts)
  participant M as ERP MCP server (enforcement point)
  participant P as Cedar
  participant E as ERP (system of record)
  participant V as Verifier
  U->>C: task parameters, task_id, root grant id (not the criteria)
  U->>V: TaskIntent (task_id, typed criteria), registered directly
  C->>I: narrow my grant for the worker, for this task
  I-->>C: grant_id (a reference, not a credential)
  C->>W: A2A SendMessage (task_id, grant_id)
  W->>I: redeem grant_id with the worker's own credential
  I-->>W: access token bound to the grant
  W->>M: MCP tools/call po_create
  M->>I: introspect token, load grant
  M->>P: principal / action / resource / context permitted?
  P-->>M: allow or deny
  M->>E: write, stamped with grant_id by the enforcement point
  M-->>W: result
  W-->>C: task completed + claim
  V->>E: read-only audit query
  V->>M: decision log, MCP exchange records
  V->>I: grants, redemptions, counted calls
  V->>W: GetTask
  V-->>U: AssuranceReport
```

## 4. The wider system, with what is and is not in this package

```mermaid
flowchart TB
  subgraph B[BASELINE: in this package]
    CT[Contracts: typed records + JSON Schema]
    VE[Verification engine]
    EP[Enforcement point at the MCP door + Cedar policy]
    SIM[Simulated ERP and authorization server]
    AG[A2A coordinator and worker]
    HA[Harness: end-to-end scenarios, adversarial pack]
    CLI[Demo CLI]
  end
  subgraph U[UNMERGED: not in this package]
    CP[Control plane:<br/>task and agent registry, sealed run artifacts,<br/>pinned trusted stack, release gate G0 to G8]:::out
    EA[External agent assurance:<br/>black-box verifiers for a Git host and a CRM]:::out
    RG[45-case authorization regression suite]:::out
    DL[Design Lab: React interface on synthetic<br/>and imported run files, separate repository]:::out
  end
  subgraph RS[RESEARCH: not in this package]
    EI[Evidence integrity:<br/>signed checkpoints, task manifest]:::out
    OR[External agent workflow system<br/>as a workload source]:::out
  end
  subgraph PR[PROPOSED: no code]
    API[Read-only versioned JSON API]:::out
    AUTH[Authenticated mandates and approvals]:::out
    PERF[Monitoring and analytics:<br/>agent performance and reliability]:::out
    MT[Multi-tenant operation]:::out
  end
  CT --> VE
  VE --> CP
  CP --> EA
  CP -. would feed .-> API
  API -. would feed .-> DL
  EI -. would seal .-> CP
  classDef out stroke-dasharray: 5 5
```

Arrows into dashed boxes describe how the pieces are intended to fit. **No integrated runtime containing all of them
has been built.** The unmerged lines were developed on different base commits and have never run together; they
merge without textual conflict, which says nothing about whether they work together.

## 5. Who supplies which record

| Record | Supplied by | Treated as | Used for |
|---|---|---|---|
| Task intent and acceptance criteria | The requester, directly to the verifier | The request | What every result is measured against |
| Completion status, claimed result id | The agent (worker), relayed by the coordinator | Claim, source class `self_reported` | Shown and compared. Never evidence |
| A2A task state as the coordinator tells it | The orchestrating agent | Claim | Shown only |
| A2A task state as the verifier reads it from the worker | The worker's A2A server, answering the verifier | Observation by the verifier of what that server says | Protocol conclusion only |
| Grants, narrowing, redemptions, revocations, counted calls | The authorization server | Enforcement record | Authorization conclusion |
| Allow and deny decisions, MCP exchange records | The enforcement point | Enforcement record, **the enforcement point's own** | Authorization and protocol conclusions |
| Purchase orders with the grant stamp | The system of record; the stamp is written by the enforcement point from the validated token, never from agent input | System-of-record evidence | Outcome conclusion, and the write join in authorization |

Two things this table is designed to stop a reader from assuming:

- **A signature is not truth.** Where signing exists (research line only), it shows who issued a record and that it
  was not altered. A signed record of a false conclusion is an authentic record of a false conclusion.
- **A shared credential is not attribution.** An account is a credential, not a task and not an agent. On the
  baseline, records are bound to a task by the enforcement point's grant stamp. On the external-agent line, where a
  real system offers only an account and a time window, attribution is an open defect (ticket EA-T26).
