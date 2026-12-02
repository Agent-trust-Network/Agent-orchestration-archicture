# ERP MCP server: the enforcement point (AA-008)

MCP over Streamable HTTP (spec 2026-07-28, official `mcp` SDK 2.3.0) in front of the simulated ERP, as in `docs/architecture/01-interfaces.md` section 2. `pep_id` is `erp-mcp`. Tools: `po_create`, `po_submit`, `po_cancel`, `po_get`. The worker sends `Authorization: Bearer <access_token>` on every request.

## Run and test

```sh
.venv/bin/python -m unittest discover -s services/erp_mcp/tests -t .     # 73 tests, real MCP client against the running server
.venv/bin/python -m unittest discover -s services/authz/tests -t .
```

In one process (tests, harness): `services/erp_mcp/testbed.py`, `with Testbed() as tb:` gives `authz_url`, `mcp_url`, `erp_write_url`, `erp_audit_url`, `decision_audit_url`, `client_secrets[...]` for the principals of interfaces section 5, `erp_audit_token`, `decision_audit_token`, a `ManualClock`, and helpers `authz_call`, `redeem`, `decisions`, `erp_orders`.

As separate processes (secrets in the environment, see the module docstrings):

```sh
AUTHZ_CLIENTS_FILE=clients.json .venv/bin/python -m services.authz
SOR_ERP_AUDIT_TOKEN=... AA_AUTHZ_URL=... AA_PEP_CLIENT_SECRET=... AA_PEP_SERVICE_KEY=<64 hex> \
  .venv/bin/python -m services.sor_erp --validator services.erp_mcp.validator:from_env
AA_AUTHZ_URL=... AA_PEP_CLIENT_SECRET=... AA_PEP_SERVICE_KEY=<same> AA_DECISION_AUDIT_TOKEN=... \
  .venv/bin/python -m services.erp_mcp --erp-url http://127.0.0.1:<write port>
```

## What is enforced where

Every attempt runs `Enforcer.authorize` (`enforcer.py`) and writes exactly one `PolicyDecision`, allowed or denied. Any exception at any step is a deny.

| Order | Stage | Check | Source of truth |
|---|---|---|---|
| 1 | `token_validation` | bearer token present; introspection reachable, well formed and active | authorization server, `POST /introspect` with this component's own client secret |
| 2 | `grant_check` | audience is `erp-mcp`; not revoked; inside `not_before`..`expires_at` (re-checked here against this component's clock, not taken on the server's word); approval recorded when required; `calls_used < max_calls` | the grant returned by introspection |
| 3 | `policy` | arguments well formed (integers only; no stamp, grant, task or principal keys); the grant's constraints for the action are understood; for an existing order, read it through the ERP and resolve its stamped grant to a task; then Cedar | `args.py`, the ERP, the authorization server, `policy/erp.cedar` |
| 4 | `grant_check` | the call is counted by the authorization server, which refuses atomically past the budget; a refusal here is a deny | `POST /grants/{id}/calls` |
| 5 | | only now the ERP write API is called | |

Cedar (see `policy/README.md`): static files, parsed once, permit-only, any error is a deny, `policy_sha256` in every decision.

Denied tool calls return an MCP tool error with `structuredContent` exactly `{denied: true, decision_id, reason_codes}`. Allowed calls return `{denied: false, decision_id, purchase_order, idempotent_replay?}`. If the ERP refuses or fails after an allow, the result is a tool error `{denied: false, decision_id, error: "erp_error" | "erp_unavailable", erp_status, erp_error}`: **an allow decision means the action was authorized, not that the write happened.** The system of record says what happened.

### The decision record

`resource` always has `type` (`"purchase_order"`) and `po_id` (null when no order is known), plus `vendor_id`, `currency`, `total_minor` once known, and `stamped_grant_id`, `stamped_task_id`, `status` for an existing order. `context` has `path` (`mcp` or `erp_direct`), `token_fp` (8 hex of the token's SHA-256, never the token), `write` (true for create, submit, cancel; false for read), `tool`, `calls_used`, `cedar_decision`, `policy_ids`, `cedar_errors`, `detail`, and `idempotency_key` for creates that arrive over MCP.

**Creates:** the allow decision of an MCP `po_create` is written after the ERP answers, in a `finally`, so that `resource.po_id` is the new order's id and `context.erp_status` is the ERP's status. If the write fails the decision is still written, with `po_id: null`. The decision id is fixed before the write and travels to the ERP inside the signed context. The gap this leaves: if the process dies between the ERP write and the log append, that order has no decision. All other decisions (every denial, and allows for submit, cancel, read) are written before the ERP is called. For a create made **directly** against the ERP write API, the validator answers before the ERP creates the order and never sees the body's idempotency key, so that allow decision has `po_id: null` and no `idempotency_key`; join it by `grant_id`, vendor, currency and total.

For a request with no usable token the `principal` is the placeholder `{"principal_id": "unauthenticated", "kind": "agent"}` (the contract requires a principal).

### Reason codes (`reasons.py` is the single list)

| Stage | Codes |
|---|---|
| `token_validation` | `token.missing`, `token.malformed` (AA-049: over 512 characters or outside RFC 6750 b64token; never introspected), `token.unknown`, `token.expired`, `token.inactive`, `authz.unavailable`, `introspection.malformed`, `pep_context.invalid`, `pep_context.replayed` |
| `grant_check` | `grant.audience_mismatch`, `grant.revoked`, `grant.expired`, `grant.not_yet_valid`, `grant.not_active`, `grant.approval_missing`, `grant.call_budget_exhausted`, `authz.unavailable` (call counting unreachable) |
| `policy` | `args.unknown_tool`, `args.invalid`, `args.stamp_field_forbidden`, `erp.lookup_failed`, `resource.not_found`, `resource.stamp_unresolved`, `policy.unknown_constraint`, `policy.evaluation_error`, `policy.no_permit` |
| `policy`, explanations added to `policy.no_permit` | `policy.principal_not_delegate`, `policy.action_not_permitted`, `policy.vendor_not_allowed`, `policy.amount_over_limit`, `policy.currency_not_allowed`, `policy.task_mismatch` |
| allow | `policy.permit` |

The explanation codes are computed by this component after Cedar has denied. They describe the denial; Cedar made it.

## The trust boundary, exactly

```
worker ──MCP, bearer token──▶ ERP MCP server ──signed caller context──▶ ERP write API ──▶ validator (this component) ──▶ record
worker ──bearer token, directly────────────────────────────────────────▶ ERP write API ──▶ validator (this component) ──▶ record
```

The ERP stamps records only from the `CallerContext` its validator returns, and the validator is `validator.PepTokenValidator`. So there are two ways in and both end in the same code:

- **A worker token sent straight to the ERP** runs the same five steps above and is logged with `context.path = "erp_direct"`. No token: the ERP itself answers 401 before it consults the validator (recorded in the ERP's `denials`, not as a `PolicyDecision`).
- **The MCP server's own calls** carry no worker token. They carry a caller context (`pep_context.py`): `pepctx.<claim>.<HMAC-SHA256>` naming the principal, grant and task established by introspection, the one action and order (for a create: vendor, currency and total) that was decided, the decision id, a 30-second expiry and a nonce. The validator checks the MAC before parsing anything, then that the action and resource match what the ERP is really being asked, then expiry, then that the nonce is unused. The key is 32 random bytes made at start-up and held only by the enforcement point and the validator. A worker cannot produce or alter a context without it; a context it somehow observed cannot be replayed, retargeted or kept. A refused context is logged as a deny (`pep_context.invalid`) that believes nothing in it.

An order may be submitted, cancelled or read only by a grant of the **same task** as the grant stamped on it. This closes the limit noted in the ERP's README. The task of the stamped grant is asked of the authorization server.

The decision log is served on its own port, GET only, with its own bearer credential (the verifier's): `GET /audit/decisions?task_id=&grant_id=&cursor=&limit=` returns `{records, complete, next_cursor, as_of}`. Unknown or repeated parameters are refused.

## MCP exchange observations (AA-020, AA-045, AA-049, AA-050)

Every HTTP request to the MCP listener leaves a trace, whether or not a decision was made for it (`exchange_log.py`; an ASGI wrapper outside the SDK's application, so a request the SDK refuses before any handler runs is recorded too), whatever protocol version answered it, with the HTTP status of the answer (AA-046, review R4-04: a status that was an `HTTPStatus` member used to be stored as null). The same audit listener serves them, read-only, with the same credential:

- `GET /audit/mcp-exchanges?task_id=&since=&cursor=&limit=` returns `{records, complete, next_cursor, as_of, task: {state, stored, dropped, cap}}`: the records attributed to that task, oldest first. `complete` is about **that task only** (AA-045): false on a page that is not the last, when the task's own records went over its cap, and when the task was, or may have been, evicted (`task.state`: `tracked`, `not_seen`, `evicted`, `unknown_possibly_evicted`). `since` (RFC 3339) is the moment before which the task cannot have made a request; the verifier passes the earliest `not_before` of the task's grants, so that a task the log never saw can be told from one it may have evicted.
- `GET /audit/mcp-exchanges?cursor=&limit=` (no `task_id`): everything kept, attributed and the unattributed sample, `{records, complete, next_cursor, as_of, dropped}`.
- `GET /audit/mcp-unattributed?from=&to=` returns `{records: [{minute, total, by_reason, by_version}], complete, next_cursor: null, as_of, totals, sample}`: per minute of the window, the requests that could not be attributed to any task. `complete` is false when a minute of the window has already been folded away.

Each record is an `ExecutionObservation`, `kind: "mcp_exchange"`, `source_class: "enforcement_point"`. `grant_id` is not accepted; unknown or repeated parameters are 400.

| `data` key | Meaning |
|---|---|
| `pep_id`, `seq` | this enforcement point; position in its log |
| `http_method`, `http_status` | of the request and of the answer |
| `protocol_version` | the `MCP-Protocol-Version` request header. At 2026-07-28 there is no handshake and no session: the version a request names and the server answers 200 to is the negotiated one |
| `protocol_version_body` | `params._meta."io.modelcontextprotocol/protocolVersion"`, when the body could be read |
| `method`, `tool` | JSON-RPC method and, for `tools/call`, the tool name, read from the body (first 64 KiB); the `Mcp-Method` / `Mcp-Name` header value when the body cannot be read |
| `mcp_method_header`, `mcp_name_header` | whether the routing headers were present |
| `bearer_presented`, `token_fp` | whether a bearer token came, and the 8-hex fingerprint the decision log also carries. Never the token |
| `decision_id` | the decision made for this request, or null (no tool handler ran) |
| `grant_id`, `principal_id`, `task_known`, `task_attribution` | see below. `principal_id` (AA-046): the principal whose token made the request, as the authorization server resolved it |

No tool arguments and no response body are kept. Names longer than 64 characters or not printable ASCII are replaced by a fixed text.

**Which task.** A request is ATTRIBUTED when its bearer token was resolved by the authorization server to a grant and a task: by the tool handler (`task_attribution: "grant"`), or, for any other request that carries a bearer token (discovery, `tools/list`, `initialize`, a tool call the SDK refused before a handler ran), by asking the authorization server when the record is written (`"introspection"`; `"token_fingerprint"` when that token's answer is already held, compared by the token's full SHA-256, never served). Everything else is UNATTRIBUTED, by reason: `no_token`, `malformed_authorization`, `bearer_refused` (AA-049, below), `unknown_token`, `introspection_refused` (the authorization server answered 4xx), `token_not_resolved` (it did not answer: transport failure or 5xx). Unattributed counts are information only; the verifier never holds them against a task (AA-049, review R5-01).

**Bearer shape (AA-049, review R5-01, R5-09).** A bearer value is introspected only if it is 1 to 512 characters of RFC 6750 `b64token` (`[A-Za-z0-9-._~+/]+=*`); the authorization server issues 43 (`secrets.token_urlsafe(32)`). Anything else is answered `401 {"error": "invalid_token"}` with `WWW-Authenticate: Bearer error="invalid_token"` by the recorder, before the MCP SDK, the tool handler or the authorization server sees it, and counted `bearer_refused`; the ERP's direct door denies it with `token.malformed` without introspecting. Before, one request with `Bearer ` + 12,000 bytes 0xFF made the introspection body exceed the authorization server's 64 KiB limit, the request was counted `token_not_resolved`, and the verifier switched off every task's MCP checks for that minute. A control character in the header is refused by the HTTP server itself (400). A well-formed value the authorization server does not know is asked about once and remembered (by SHA-256, `known_tokens` entries); the tool handler's own "unknown" answer counts as that question. Measured (`tests/test_aa049_unattributed.py`): 10,000 oversized requests, 10,000 x 401, 0 authorization-server audit events; the same made-up token 21 times, 1 event.

**A token the authorization server could not be asked about (AA-049).** Such a request (`token_not_resolved`) is counted and also kept, by the token's SHA-256, in a bounded waiting table (`pending_tokens` 1,000 tokens x `pending_per_token` 32 requests). When the token is resolved later (a tool handler's decision, or a later introspection), its waiting requests move into that task's records with `task_attribution: "introspection_deferred"`, and into no other task's. What the table drops is counted (`stats()["pending_dropped"]`) and is in no task's records.

**Two stores, separate bounds (AA-045, review R4-01).** Unattributed requests are never kept one by one: they are counted (total, by reason, by `MCP-Protocol-Version` header, at most 16 values then `(other)`, by minute, at most 1,440 minute buckets, older ones folded into one figure) and the newest 64 are kept as a sample with `task_id: ""`. Attributed records are kept per task: at most `per_task_cap` per task (default 200; an honest task leaves 3), and (AA-050, review R5-03) over it the task keeps its earliest 100 and its latest 100 records and, besides them, up to `per_task_cap` records that would fail a protocol check (no HTTP status; answered under another MCP version than 2026-07-28, header or body; a tool call without `Mcp-Method`/`Mcp-Name` or answered without a decision; the first record of each distinct principal and version pair). A failing record is never dropped for a passing one. The rest is counted, so only that task's own read becomes incomplete, and the verifier still holds a kept failure against it; at most `max_tasks` tasks (default 10,000), and when one more arrives the task whose last request is oldest is evicted whole (the enforcement point does not know when a task ends, so "oldest completed" is approximated by "least recently active"). An evicted task's read says `evicted`; evicted task ids are remembered (100,000, as SHA-256), and once one of those had to be forgotten a read for an unknown task says `unknown_possibly_evicted` unless `since` excludes it. No unattributed request and no other task's request can drop a task's records; another task can only cause the eviction above. `ErpMcpServer(exchange_limits={"per_task_cap", "max_tasks", "tombstones", "sample", "minutes", "known_tokens", "pending_tokens", "pending_per_token"})`.

Measured (`tests/test_aa045_exchange_store.py`, verifier `tests/test_aa046_realstack.py`): 100,000 tokenless requests leave a task's read unchanged and complete, the unattributed counters and sample stay at their bounds, and traced memory grows by well under 16 MiB; 5,000 other tasks with tokens leave an honest task's protocol conclusion `conformant`. Worst case kept: `max_tasks` x `per_task_cap` records (2,000,000 at the defaults, which takes 10,000 tasks with valid grants making 200 requests each).

## What is simulated

The authorization server and the ERP are simulators written by us. Tokens, grants and approvals exist only in the simulator's memory. Agents in the tests are scripted MCP clients.

## What is NOT covered

- **Bearer tokens are not sender-constrained.** A stolen worker token works for whoever holds it until it expires (at most 300 s) or the grant is revoked.
- **State is in memory.** The decision log, the exchange log, the nonce table and everything in the authorization server are lost on restart.
- **A client can keep requests out of its task's records by sending them without its token** (review R4-05): they are counted as unattributed, by reason and version, and the verifier reports the count as information, never as a failure of any task. The protocol checks cover what a client sent with its task's token.
- **Exchange records are this component's own account** of the requests it served, like the decision log. They are not signed. Requests to the ERP's own write API (the second door) are not MCP and leave no exchange record. In a split deployment only the MCP server process has an exchange log. The log is append-only by construction of the code, not tamper-evident: nothing is signed or chained.
- **The enforcement point and the authorization server are trusted.** A forged decision log or a dishonest introspection answer is out of scope in M1.
- **Any write path that does not go through the ERP's validator is not covered**: the SQLite file itself, another process holding it, an ERP started with a different validator, a customer system with another door.
- Anyone who can read the service key (process memory, the environment of a split deployment) can impersonate the enforcement point to the ERP.
- `tools/list` and protocol discovery are answered without a token; only `tools/call` is checked. The SDK's bearer middleware is deliberately not used, because it would refuse with HTTP 401 before a decision could be written.
- Checks and the write are not one transaction: a grant revoked after step 4 and before the ERP call still gets that one write (the context lives 30 s). A counted call whose ERP write then fails stays counted. The order lookup for the policy stage and the later write are separate reads.
- The order lookup for a denied call is an uncounted ERP read; its result is never returned to the caller.
- Split deployment: the ERP process and the MCP server process each keep their own decision log (`AA_DECISION_AUDIT_PORT` serves the ERP side's). Only the in-process testbed has a single log. Tested only as far as `ValidatorFactory` goes.
- Rate limiting, TLS, and anything beyond loopback. Cedar engine advisory GHSA-m84h-6f26-p3p7 (see `policy/README.md`). Not security reviewed.

## Differences from `01-interfaces.md` section 2

1. Revocation, expiry and wrong audience are reported by introspection as inactive, so the enforcement point learns of them in step 1; they are still logged with `stage: grant_check` as the interface assigns them.
2. Call counting (step 4) happens after the policy stage, because only allowed calls are counted; a refusal there is logged with `stage: grant_check`.
3. The "service credential plus caller context" is one signed bearer value, because the ERP's validator interface receives only the token.
4. Successful and ERP-error results also carry `denied: false` and `decision_id`. The decision log accepts `limit`.
5. It relies on three additions to the authorization server's interface, listed in `services/authz/README.md`.
6. `GET /audit/mcp-exchanges` (AA-020) and `GET /audit/mcp-unattributed` (AA-045) are not in the interfaces document.
