# Architecture decision records

Format: decision, evidence, rejected alternatives, status. Evidence paths are relative to `docs/`.

## ADR-001 Verify and test; do not build a gateway or identity system
**Decision.** Our code is the contracts, the verifier, the harness and thin adapters. Gateways, identity providers and policy engines are integrated or used as systems under test.
**Evidence.** At least eight products proxy A2A and MCP with inline authorization; every major identity vendor ships agent identity (`research/M1-protocols-identity-gateways.md`). Founder directive of 2026-11-17, lesson 6.
**Rejected.** Inline gateway of our own (commodity, puts us in the traffic path). **Status:** accepted.

## ADR-002 Enforcement happens at the resource's own front door
**Decision.** The enforcement point is the ERP's MCP server, which validates the grant and asks the policy engine on every call. The ERP's direct write API requires the same grant-bound token. The verifier and harness never enforce; they observe and test.
**Evidence.** Mission 4: a narrow gate with its own inputs beat a second verifier (`audit/lab-audit.md` 1.6). M1 research: a product outside the identity provider and resource server is advisory unless it is the only network path.
**Rejected.** Prompt-level or framework-hook enforcement (cooperative, removable). **Status:** accepted.

## ADR-003 Typed criteria against retrieved records; no prose, no name matching
**Decision.** Acceptance criteria are typed (`contracts/assurance-contracts.schema.json`, `Criterion`). The verifier evaluates only those, only on records it retrieved itself, and returns `not_establishable` for anything else. Incomplete retrieval can never produce `verified`.
**Evidence.** Workbench: 121 of 131 prose statements not establishable; re-review found false "Verified" from check names, bot approvals and truncated retrievals (`security/workbench-rereview.md`).
**Rejected.** LLM or regex reading of agent text. **Status:** accepted.

## ADR-004 Records are bound to a task by the enforcement point, not by the agent
**Decision.** The enforcement point stamps each record with the `grant_id` from the validated token. Criteria select on that stamp by default. Identifiers written by an agent are labels only.
**Evidence.** Profile v0.2 NE-07 and T1 rule 6 (agent-written ids are labels); Stage 2a observed attribution by credential held, and label-based attribution was wrong on 3 of 3 mislabelled events (closure record F2).
**Status:** accepted.

## ADR-005 Two different SDKs in two languages for the first interoperability proof
**Decision.** Coordinator on the official Python A2A SDK; worker on the official JavaScript A2A SDK with the TypeScript MCP SDK; MCP server on the Python MCP SDK. If the JavaScript SDK does not speak A2A 1.0 on the wire, AA-004 picks the Go SDK instead.
**Evidence.** Lab audit: every existing agent is ours on one SDK. M1 research: frameworks are split between A2A 0.3 and 1.0, so the version must be observed, not assumed.
**Rejected for M1.** LLM-driven framework agents (ADK, CrewAI, LangGraph): they need a model credential or a model download, which is a founder decision. Planned as AA-015. **Status:** accepted, pending AA-004.

## ADR-006 Cedar as the policy engine, behind a small interface
**Decision.** Cedar evaluates principal, action, resource and context built from the grant. The enforcement point talks to it through one function so OPA can replace it.
**Evidence.** Cedar and OPA are both active and Apache-2.0; neither computes delegation narrowing natively (M1 research section 5), so narrowing is done at token exchange and re-checked by policy.
**Status:** accepted, pending AA-004 review of the Python binding.

## ADR-007 The authorization server is a labelled simulator in M1
**Decision.** A small local issuer with the shape of OAuth token exchange (RFC 8693) and `authorization_details` (RFC 9396): grants, narrowing, single-use redemption, expiry, revocation, introspection. Reuses the Mission 4 design and test cases, not its code.
**Rejected for M1.** Keycloak or a hosted identity provider (setup cost; a hosted one needs accounts). A real provider is a later ticket. **Status:** accepted.

## ADR-008 This is a new product track; profile v0.2 stays frozen
**Decision.** Nothing in the frozen profile or the Lab 2 reference is edited. Profile non-goal NG-2 (no verifier service or gateway product) and T1's "re-query not authorized" were written for the earlier track. The founder directive of 2026-11-17 asks for an independent verification component that reads system records, on a local prototype. I read that as authorizing it for this track only.
**Status:** accepted as my reading; flagged to the founder for confirmation, not blocking.

## ADR-009 No worktrees in this session; isolation by directory ownership
**Decision.** This session cannot create Git worktrees. Each ticket names the directories its engineer may write. Engineers do not commit. The Engineering Lead reviews, runs the tests and commits each ticket separately.
**Status:** accepted; revisit if the session is restarted with worktrees enabled.

## ADR-010 Outcome of AA-004: pinned stack and the Cedar risk
**Decision.** Worker stays on JavaScript/TypeScript (`@a2a-js/sdk` 1.3.0). Coordinator on `a2a-sdk` 1.3.0. MCP server on `mcp` 2.3.0; MCP client on `@modelcontextprotocol/client` 2.4.0, not the older `@modelcontextprotocol/sdk`, whose source stops at the 2025-11-25 revision. M1 targets MCP 2026-07-28 and A2A 1.0, both observed on the wire (`spikes/aa004/evidence/`, 34 of 34 checks, re-run by the Lead).
**Cedar.** `cedarpy` 4.12.2 is a third-party binding and its bundled engine is inside advisory GHSA-m84h-6f26-p3p7 (memory exhaustion in the policy parser). Accepted for this local prototype under three conditions: policy text is static files, never built from request data; any evaluation error is treated as deny; policies are written permit-only over a default deny, because a `forbid` that errors is skipped. OPA remains the reviewed fallback. Revisit before anything leaves loopback.
**Not verified.** gRPC, auth hooks (source-read only), Linux.
**Status:** accepted.
