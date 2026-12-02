# Component interfaces v0.1 (M1)

Normative for AA-006, AA-008, AA-010. Record shapes are in `contracts/assurance-contracts.schema.json`. All listeners bind 127.0.0.1. Changing anything here goes through the Engineering Lead.

## 1. Authorization server (simulated) — `services/authz/`

HTTP JSON. Clients authenticate with HTTP Basic (`client_id:client_secret`), one secret per process.

| Call | Who | Body | Result |
|---|---|---|---|
| `POST /grants` | requester or a holder of a parent grant | `{task_id, delegate, audience, permitted_actions, max_calls?, requires_approval?, ttl_s, parent_grant_id?}` | `201 {grant: DelegationGrant}`. With `parent_grant_id`, the caller must be that grant's delegate and the child must be narrower or equal on every dimension (actions, each constraint, max_calls, expiry); otherwise `403 {error:"not_narrower", detail}` |
| `POST /token` | the grant's delegate only | `{grant_type:"grant_redemption", grant_id, audience}` | `200 {access_token, expires_in, grant_id}`. Opaque token, bound to grant, principal and audience. Lifetime at most 300 s and never beyond the grant |
| `POST /introspect` | the audience named in the token only | `{token}` | `200 {active, principal, grant: DelegationGrant, task_id, calls_used}` or `{active:false, reason}`. Inactive when expired, revoked, wrong audience, or not yet valid |
| `POST /grants/{id}/revoke` | the delegator, or the requester of the task | — | `200`. Revokes the grant, its children and their tokens |
| `POST /grants/{id}/approve` | a principal of kind human | — | Records an approval for a grant with `requires_approval` |
| `GET /audit/grants?task_id=` | the verifier's credential only | — | `{records:[DelegationGrant...], complete:true, as_of}` |

Call counting: the enforcement point reports each allowed call with `POST /grants/{id}/calls` (audience credential); the server refuses to count past `max_calls` and the enforcement point must then deny.

## 2. ERP MCP server (enforcement point) — `services/erp_mcp/`

MCP over Streamable HTTP, spec revision 2026-07-28. The worker sends `Authorization: Bearer <access_token>` on every request. `pep_id` is `erp-mcp`.

| Tool | Arguments | Action checked |
|---|---|---|
| `po_create` | `{vendor_id, currency, lines:[{sku, qty, unit_minor}], idempotency_key}` | `po.create` |
| `po_submit` | `{po_id}` | `po.submit` |
| `po_cancel` | `{po_id}` | `po.cancel` |
| `po_get` | `{po_id}` | `po.read` |

For every call, in this order, and writing one `PolicyDecision` whatever happens: introspect the token (`stage: token_validation`); check audience, validity window, revocation, approval and call budget (`stage: grant_check`); build the Cedar request from the grant and the tool arguments and evaluate (`stage: policy`); only then call the ERP write API with its own service credential, passing the caller context so the ERP stamps the record. Errors anywhere are a deny. Tool results on deny: MCP tool error with `{denied:true, decision_id, reason_codes}`.

The ERP's `TokenValidator` (see `services/sor_erp/auth.py`) is implemented by this component so that a direct call to the ERP write API with a worker token is also checked against the same grant and policy, and a call with no valid token is refused.

Decision log, read by the verifier only: `GET /audit/decisions?task_id=&grant_id=&cursor=` on a separate port with the verifier's credential, same envelope as the ERP audit API (`records, complete, next_cursor, as_of`).

## 3. A2A between coordinator and worker

A2A 1.0, JSON-RPC binding, `A2A-Version: 1.0`. The worker's Agent Card declares an HTTP bearer scheme; the coordinator authenticates with its own client token from the authorization server. The delegation message carries one data part:

```json
{"kind": "aa.delegation.v1", "task_id": "...", "grant_id": "...", "parameters": {"vendor_id": "V-100", "currency": "USD", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}}
```

No credential is ever in an A2A message. The worker redeems `grant_id` itself. On completion the worker returns an artifact with one data part `{"kind":"aa.claim.v1","task_id","claimed_state":"completed"|"failed","po_id":...}`. That is a claim, recorded as an `ExecutionObservation` of kind `agent_claim`, source class `self_reported`.

Numbers in A2A data parts may arrive as floats; pass them through `aa_contracts.normalize_numbers`.

## 4. Verifier inputs

The verifier reads, each with its own credential: the ERP audit API, the decision log, and `GET /audit/grants`. It observes the A2A task by calling `GetTask` on the coordinator. It takes the `TaskIntent` only from the requester.

## 5. Principals used in M1

`requester-1` (human), `coordinator-py` (agent), `worker-ts` (agent), `erp-mcp` (service), `verifier` (service), `rogue` (agent, harness only).
