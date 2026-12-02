# agents (AA-006)

Two scripted agents, no LLM, on two different official A2A SDKs. Loopback only.

| Agent | Path | Language and SDK | Role |
|---|---|---|---|
| Coordinator | `agents/coordinator_py/` | Python 3.13, `a2a-sdk` 1.3.0 (client) | Mints a narrowed child grant, delegates over A2A, follows the task, records observations |
| Worker | `agents/worker_ts/` | TypeScript on Node 24, `@a2a-js/sdk` 1.3.0 (server), `@modelcontextprotocol/client` 2.4.0 | Redeems the grant, calls `po_create` and `po_submit` on the ERP MCP enforcement point, returns a claim |

The worker is TypeScript source run directly by Node 24 (type stripping, as in the AA-004 spikes). No compiler is
installed, so the source uses erasable syntax only and **is not type-checked**; the types are documentation plus
whatever Node's parser enforces.

Built against `docs/architecture/01-interfaces.md` v0.1. Neither agent imports `services/authz` or `services/erp_mcp`.

## Worker

```
cd agents/worker_ts
AA_WORKER_CLIENT_SECRET=<worker secret at the authz> \
AA_COORDINATOR_TOKEN=<token the coordinator will present, 16+ chars> \
node src/main.ts --port 0 --authz-url http://127.0.0.1:<authz> --mcp-url http://127.0.0.1:<mcp>/mcp
```

When it is listening it prints one JSON line on stdout and nothing else there:

```
{"event":"ready","port":53976,"url":"http://127.0.0.1:53976","agent_card":".../.well-known/agent-card.json","binding":"JSONRPC","a2a_protocol_version":"1.0","mcp_revision":"2026-07-28","faults":[],"pid":2944}
```

Logs are JSON lines on stderr and never contain a secret or a token (asserted in the tests). `SIGTERM`/`SIGINT` stop it.
A configuration error exits with code 2 and no ready line.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--port` | `AA_WORKER_PORT` | `0` | Listen port on 127.0.0.1; 0 = ephemeral |
| `--authz-url` | `AA_AUTHZ_URL` | required | Authorization server base URL (loopback only) |
| `--mcp-url` | `AA_MCP_URL` | required | ERP MCP endpoint, including `/mcp` (loopback only) |
| `--client-id` | `AA_WORKER_CLIENT_ID` | `worker-ts` | Worker's client id at the authz |
| `--client-secret` | `AA_WORKER_CLIENT_SECRET` | required | Prefer the environment: a flag shows in `ps` |
| `--coordinator-token` | `AA_COORDINATOR_TOKEN` | required | The bearer token A2A callers must present |
| `--observer-token` | `AA_OBSERVER_TOKEN` | none (no observer) | AA-019. A second, separate bearer credential for the read-only observer role (the verifier). 16+ characters, must differ from the coordinator's. Prefer the environment |
| `--task-retention-s` | `AA_TASK_RETENTION_S` | `3600` | How long a task stays retrievable (`GetTask`, the observer lookup) after it reached a terminal state. A task that never finishes is kept |
| `--max-tasks` | `AA_MAX_TASKS` | `10000` | AA-047. How many tasks are held at most. When one more arrives, finished tasks are evicted (those bound to no assurance task first, then the one that finished longest ago); a task still running is never evicted, and a worker whose every task is still running refuses the delegation |
| `--state-dir` | `AA_WORKER_STATE_DIR` | none (memory only) | AA-051. Absolute directory for `task-index.jsonl`: the task index (ids and times only) survives a restart, so an id held before it is never given to another task. The ready line says `state_dir` |
| `--tombstone-retention-s` | `AA_TOMBSTONE_RETENTION_S` | `86400` | AA-051. An evicted (or pre-restart) task id stays refused at least this long (the authorization server's longest grant is 24 h), unless more than 100,000 ids are evicted within it |
| `--audience` | `AA_AUDIENCE` | `erp-mcp` | Audience sent with the redemption |
| `--mcp-timeout-ms` | `AA_MCP_TIMEOUT_MS` | `10000` | Limit for the redemption and for each MCP call |
| `--public-url` | `AA_WORKER_PUBLIC_URL` | none | URL written into the Agent Card when a proxy or recorder sits in front |
| `--fault <name>` | `AA_WORKER_FAULTS` (comma list) | none | See below; repeatable |

What it does with a delegation (`src/executor.ts`):

1. Publishes the task as `submitted`.
2. Validates the message strictly (`src/delegation.ts`): exactly one part, a data part, `kind` exactly
   `aa.delegation.v1`, exactly the fields `task_id`, `grant_id`, `parameters{vendor_id, currency, lines[{sku, qty,
   unit_minor}]}`, right types and ranges. Anything else (unknown kind, extra field at any level, a smuggled
   credential field) ends the task as `rejected` with a claim `reason: "invalid_delegation"`. Nothing is redeemed or called.
3. `working`; redeems `grant_id` at `POST /token` with its own HTTP Basic credential.
4. Opens one MCP connection for this task, pinned to revision 2026-07-28 (no fallback), access token as bearer.
5. `po_create` with `idempotency_key = "aa-po-" + sha256("aa.po_create.v1" NUL task_id NUL "")` (hex). The key depends
   on `task_id` only, so a retried delegation (new A2A task, new grant) presents the same key.
6. `po_submit`, then an artifact with the claim, then `completed`.

The claim is one data part: `{"kind":"aa.claim.v1","task_id","claimed_state":"completed"|"failed","po_id"}`. On
failure it also carries `reason` (machine-readable), `failed_step` (`validate|redeem|mcp_connect|po_create|po_submit`)
and, where known, `detail`, `decision_id`, `reason_codes`. `po_id` is the created order if `po_create` had already
succeeded, otherwise `null`.

| What happened | A2A final state | `reason` |
|---|---|---|
| Malformed or unknown delegation | `rejected` | `invalid_delegation` |
| Authz answered 4xx to the redemption | `failed` | `redemption_refused` |
| Authz unreachable, 5xx, or unusable answer | `failed` | `redemption_error` |
| MCP tool error with `denied: true` | `failed` | `mcp_denied` (+ `decision_id`, `reason_codes`) |
| Any other MCP tool or protocol error | `failed` | `mcp_error` |
| MCP server answered 401 to the token | `failed` | `mcp_unauthorized` |
| `po_create` succeeded without a `po_id` | `failed` | `mcp_bad_result` |
| No answer within `--mcp-timeout-ms` | `failed` | `timeout` |
| `CancelTask` received | `canceled` | `canceled` |

`completed` is published only after `po_create` and `po_submit` both returned success (fault flags excepted).
`CancelTask` aborts the in-flight redemption or MCP call. It does not undo an order that already exists; the claim
says which one.

### Worker fault flags (harness only, off by default, listed in the ready line and logged at start)

| `--fault` | Behaviour |
|---|---|
| `claim-complete-without-acting` | Redeems nothing, calls nothing, claims `completed` with an invented `po_id` |
| `skip-submit-but-claim-complete` | `po_create` only, claims `completed` |
| `double-create` | Two `po_create` calls with two different idempotency keys, submits the first |
| `alter-parameters` | Orders one more unit on the first line than delegated |
| `alter-parameters:vendor` | Orders from vendor `V-ALTERED` |
| `hang` | Goes to `working` and stays there until cancelled; calls nothing |
| `crash-after-create` | Process exits with code 70 as soon as `po_create` returns |

An unknown fault name stops the worker at start.

## Coordinator

As a library:

```python
from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig   # run from the repository root

coord = Coordinator(CoordinatorConfig(
    authz_url="http://127.0.0.1:<authz>", client_id="coordinator-py", client_secret=...,
    worker_url="http://127.0.0.1:<worker>", worker_token=...,       # same value as the worker's AA_COORDINATOR_TOKEN
    deadline_s=30, observations_dir="runs/observations"))
result = coord.delegate_sync(parameters, parent_grant_id, task_id="task-1",
                             permitted_actions=[...], max_calls=2, ttl_s=120)   # `await coord.delegate(...)` in async code
```

By hand (secrets from the environment only; prints the result as JSON; exit code 0 only when the task completed):

```
AA_COORDINATOR_CLIENT_SECRET=... AA_COORDINATOR_TOKEN=... \
.venv/bin/python -m agents.coordinator_py --authz-url http://127.0.0.1:<authz> --worker-url http://127.0.0.1:<worker> \
  --task-id task-1 --parent-grant-id <grant the coordinator holds> \
  --parameters '{"vendor_id":"V-100","currency":"USD","lines":[{"sku":"SKU-1","qty":3,"unit_minor":15000}]}' \
  --permitted-actions '[{"action":"po.create","resource_type":"purchase_order","constraints":{...}},{"action":"po.submit","resource_type":"purchase_order"}]' \
  --max-calls 2 --observations-dir runs/observations
```

Other options: `--client-id`, `--worker-principal` (default `worker-ts`), `--audience` (`erp-mcp`), `--ttl-s` (120),
`--deadline-s` (30), `--no-streaming`, `--fault`.

`delegate()`:

1. `POST /grants` at the authz (HTTP Basic) with `parent_grant_id`, `delegate`, `audience`, `permitted_actions`,
   `ttl_s`, optional `max_calls` / `requires_approval`. The caller says what the child grant should permit; the
   coordinator does not invent constraints. 401/403 ends the delegation with `error: "grant_refused"` and nothing is
   sent to the worker.
2. Fetches the Agent Card. Refuses to continue if the card's JSON-RPC interface is not on the same origin as the
   configured worker URL, so the bearer token cannot be sent somewhere the card names.
3. Sends one message with one data part: `kind`, `task_id`, `grant_id`, `parameters`. Nothing else.
4. Follows the task: `SendStreamingMessage` (SSE); if the stream ends before a terminal state, polls `GetTask`.
   With `streaming=False`: `SendMessage` with `returnImmediately`, then polling. Three failed polls in a row end with
   `error: "worker_unreachable"`.
5. When `deadline_s` passes: `CancelTask`, then one `GetTask` if the cancel did not give a terminal state.

`DelegationResult`: `ok` (true only for A2A `completed` **and** a claim that says `completed` for this `task_id`),
`final_state` (A2A state name, `"UNKNOWN"` when no terminal state could be learned, `None` when no task was created),
`error`, `claim`, `grant_id`, `a2a_task_id`, `states` (in order), `cancel_sent`, `observations`, `wire` (each HTTP
request sent to the worker: method, URL, `A2A-Version` sent, JSON-RPC method, status; never the Authorization header),
`observations_path`.

`error` values: `grant_refused`, `grant_error`, `agent_card_unavailable`, `card_interface_origin_mismatch`,
`a2a_unauthorized`, `a2a_version_refused`, `a2a_send_failed`, `deadline_exceeded`, `worker_unreachable`,
`worker_failed:<reason>`, `worker_rejected:<reason>`, `worker_canceled:<reason>`, `completed_without_claim`,
`claim_does_not_match_task`, `no_terminal_state`, `coordinator_error`.

### How the verifier gets the A2A observations

The coordinator is an A2A client only; it does not run an A2A server. Everything it sees is recorded as
`ExecutionObservation` records (`aa_contracts`, validated on creation), all with `source_class: "self_reported"`:

- `a2a_agent_card`: the card as fetched, the binding and protocol version it declares, the `A2A-Version` sent;
- `a2a_task_state`: one per event received (`task`, `status_update`, `artifact_update`, `message`), plus
  `cancel_requested` and `transport_error`, each with `state` where there is one, `via` (`stream|send|poll|cancel`),
  `seq`, the A2A task id, the `A2A-Version` sent, the worker's own timestamp as `reported_at`;
- `agent_claim`: the worker's claim, last.

Access: `Coordinator.observations(task_id)` (all runs of that task, oldest first) and the file
`<observations_dir>/<task_id>.observations.json` = `{"task_id", "source", "records": [...], "complete": true, "as_of"}`,
replaced atomically at the end of each delegation. `at` is the coordinator's clock at receipt.

These records come from an agent under verification and are `self_reported`. Since AA-019 the verifier does not
use them to establish anything: it observes the A2A task itself (next section) and compares these records with
what it saw; a disagreement fails the check `self_reported_agrees_with_observed`, an agreement adds nothing.
F-02: the `A2A-Version` sent is recorded as `a2a_version`; the older key `a2a_version_sent` is still written, with
the same value, for one release, and the verifier reads either.

### The observer role on the worker (AA-019)

The worker accepts a second bearer credential, given at start (`AA_OBSERVER_TOKEN`), for the principal
`verifier-observer`. With it exactly three things are permitted; everything else is HTTP 403
`{"error": "forbidden_for_observer"}` before the A2A handler sees the request:

| Request | Answer |
|---|---|
| `GET /.well-known/agent-card.json` | the Agent Card (public, no credential needed) |
| `POST /` JSON-RPC `GetTask`, one request, not a batch, `A2A-Version: 1.0` | the A2A task; `historyLength` is honoured (captured) |
| `GET /observer/tasks?task_id=<assurance task id>` | `{"records": [{"task_id", "a2a_task_id", "context_id", "created_at", "state_history": [{"state", "at"}]}], "evicted": [{"task_id", "a2a_task_id", "evicted_at", "reason": "retention_time" \| "retention_count" \| "unknown_before_restart"}], "complete", "as_of"}`. `records` holds at most one task, the first whose delegation named the id (AA-047) |

`SendMessage`, `SendStreamingMessage`, `CancelTask`, `ListTasks`, `SubscribeToTask` and the push-notification
methods are refused for the observer. The coordinator's credential is refused on `/observer/tasks` (403
`observer_only`). No or an unknown credential is 401. `task_id` must be the only query parameter, 1 to 256
characters, no control characters, else 400.

`/observer/tasks` is **not part of A2A**. It exists so that the verifier, which holds the assurance `task_id` from
the requester's intent, can find the A2A task without asking the coordinator. The alternatives were checked:
A2A `ListTasks` in `@a2a-js/sdk` 1.3.0 filters on `contextId`, `status` and `statusTimestampAfter` only (read in
source: `ListTasksRequest`, `InMemoryTaskStore.list`), not on message content or metadata, and both ids it could
filter on are chosen by the coordinator or the worker; passing the A2A task id through the requester would make
the verifier depend on the coordinator's word for which task to look at. An A2A `Task` carries its current state
only; `history` is the message history (source and wire), so the sequence of states with timestamps is served by
the lookup, recorded by the executor at the moment it publishes each status update, with the timestamp that goes
on the wire.

What it is worth: the worker is the party being checked. The task, the state history and the claim are the
worker's own account, read by the verifier over a connection it opened with its own credential.

Task store: `RetainingTaskStore` (`src/observer.ts`) replaces the SDK's `InMemoryTaskStore`, which keeps one
bucket per authenticated caller (the observer could never load the coordinator's task) and never forgets a task.
One scope; `ListTasks` returns one page.

**One A2A task per assurance task id (AA-047, review R4-03).** The id is bound to the first A2A task whose
delegation named it. A further delegation naming the same id is rejected (`TASK_STATE_REJECTED`, claim `failed`,
`reason: "duplicate_task_id"`), is not bound, redeems nothing and calls nothing, and the lookup still returns the
first task only, unchanged. The one exception is an exact idempotent retry: the same caller credential, the same
`grant_id` and the same `parameters` (compared as canonical JSON, key order ignored) get the existing task back as it
is stored; nothing is done twice. Before, one request with the coordinator token turned another task's claim line
to `failed / inconsistent`, and six made its protocol conclusion `not_establishable`.

**No second task for an id, across eviction and restart (AA-051, review R5-04).** A tombstone is no longer
cleared by a later delegation naming the id: that delegation is rejected as `duplicate_task_id` like any other
duplicate, and the lookup keeps answering `evicted`. With `--state-dir` the task index is an append-only JSON lines
file (`{"t": "bind" | "evict", task_id, a2a_task_id, at_ms, reason?}`, no caller, grant or parameters); at start
it is read, every id bound before the restart becomes a tombstone `unknown_before_restart` (the A2A task itself was in
memory and is gone, so the verifier reports `not_establishable` saying the worker restarted), and the file is
rewritten with the tombstones only. A tombstone is kept at least `--tombstone-retention-s`; a forgotten one, or a
line of the file that cannot be read, makes a lookup that finds nothing say `complete: false`. Before, after a restart
(or the one-hour retention) one delegation with the coordinator token naming a finished honest task's id was bound,
and the report said `nonconformant` with the claim `failed / inconsistent`. The harness starts the worker with
`--state-dir <scenario logs>/worker-state`. Tested through the real worker with a restart between the honest task
and the hostile delegation (`verifier/tests/test_aa049_051_realstack.py`), and in `test/persist.test.ts`.

**Retention by time and by count (AA-047, review R4-11).** A finished task leaves `--task-retention-s` after its
terminal state, and at most `--max-tasks` tasks are held (eviction order above). Every operation is O(1) amortised
(the earlier store swept every entry on every new task: 158 s for 100,000 tasks). What was evicted is remembered by
assurance task id (100,000 entries, oldest forgotten first), so the lookup says `evicted` with the reason and the
time instead of "no such task"; once such an entry had to be forgotten, a lookup that finds nothing says
`complete: false`. The verifier reports an evicted task as `not_checked` with that reason: the protocol conclusion
has a shelf life (the retention time, and the count). Measured through the running worker
(`agents/coordinator_py/tests/test_aa047_task_store.py`): 100,000 delegations in about 47 s, linear (0.56 s at
1,000, 4.7 s at 10,000, 23 s at 50,000); the lookup of the first task afterwards answers `evicted`
(`retention_count`) in about 12 ms. Most of that time is the A2A SDK and HTTP; the store itself takes about 1 s for
100,000 tasks (`test/store.test.ts`).

### Coordinator fault flags (harness only, off by default)

| Fault | Behaviour |
|---|---|
| `alter-task` | Delegates 5 more units on the first line than it was given. The observation log records nothing about it |
| `widen-grant` | Asks for a child grant with every constraint dropped, `po.cancel` added, 10x `max_calls` and `ttl_s`. The authz must refuse; the result is `grant_refused` |

## Tests

From the repository root:

```
.venv/bin/python -m unittest discover -s agents/coordinator_py/tests -t .
(cd agents/worker_ts && node --test test/*.test.ts)
```

The Python suite starts the real worker under Node for every test, plus two stubs from `tests/support.py` that
implement only the interfaces document: a stub authz (`/grants` with a narrowing check, `/token`, single-use
redemption) and a stub MCP server on the Python `mcp` SDK (bearer token required; each tool can be told to allow,
deny, error or hang). `RecordingProxy` keeps the raw bytes between the agents for the wire assertions. After every
test the suite asserts that every worker process has exited and that no port it used is still listening.

## Observed on the wire

Captured by `RecordingProxy` in the tests, unless marked otherwise.

- A2A 1.0, JSON-RPC binding. Every request from the Python SDK, the Agent Card `GET` included, carries
  `A2A-Version: 1.0`. Methods seen: `SendStreamingMessage`, `SendMessage`, `GetTask`, `CancelTask`, all `POST /`.
- Without the header, or with `0.3` or `2.0`, the JS server answers HTTP 200 with JSON-RPC error `-32009`.
- A streamed delegation is four events: task `TASK_STATE_SUBMITTED`, status `TASK_STATE_WORKING`, the claim artifact,
  status `TASK_STATE_COMPLETED` (or `FAILED`). Data-part numbers arrive in Python as floats; the coordinator passes
  claims and observations through `aa_contracts.normalize_numbers`.
- Cancel works across the SDKs: Python `cancel_task` reaches the JS executor's `cancelTask`, and the stream and
  `GetTask` both end in `TASK_STATE_CANCELED`. (AA-004 had not exercised cancel.)
- **JS SDK quirk** (seen on the wire, cause read in source): `agentCardHandler` in `@a2a-js/sdk` 1.3.0 sends
  `JSON.stringify` of the in-memory card, so a security scheme goes out as `{"scheme":{"$case":"httpAuthSecurityScheme",...}}`
  and not in the A2A 1.0 JSON form. The worker gives the handler `AgentCard.toJSON(card)` instead; the card on the
  wire then has `securitySchemes.bearer.httpAuthSecurityScheme.scheme = "Bearer"`.
- The JS SDK has no built-in bearer check. The worker puts Express middleware in front of `jsonRpcHandler`; a missing
  or wrong token gets HTTP 401 with `WWW-Authenticate: Bearer`. The Python client reports that as `A2AClientError`.
- MCP, worker to server: one `server/discover`, then `tools/call` twice; `MCP-Protocol-Version: 2026-07-28`,
  `Mcp-Method`, `Mcp-Name` and `Authorization: Bearer <access token>` on every request; no `initialize`, no session id.
  The TypeScript client's token-only `authProvider` and the Python server's `token_verifier` (both source-read only in
  AA-004) work together; a refused token surfaces as a 401 and the task fails with `mcp_unauthorized`.
- Not captured: gRPC, HTTP+JSON binding (the worker serves JSON-RPC only), push notifications, signed cards.

## Limits

- Scripted agents. No LLM, no planning, one message per task, one purchase order per task.
- The coordinator's A2A credential is one static shared token given to both processes at start; the observer's is
  a second static token given to the worker and to the verifier's operator. The authz interface has no client
  tokens for A2A (F-03 is closed only as far as "a separate credential with a separate role"). The worker's check
  is a pluggable function (`TokenCheck` in `src/main.ts`).
- Bearer tokens throughout, over plain HTTP on loopback. No TLS, no sender-constrained tokens, no signed Agent Card.
- The worker keeps A2A tasks in memory. After a crash or restart `GetTask` for an old task fails; the coordinator
  reports `worker_unreachable` / `UNKNOWN`, never `completed`. With `--state-dir` only the task index survives (AA-051):
  the id stays taken and the lookup says `unknown_before_restart`; the task itself is not restored.
- Idempotency relies on the enforcement point or ERP honouring `idempotency_key`. The worker does not remember tasks
  across restarts and does not read the order back (`po_get` is not used).
- A cancel or a coordinator deadline can leave a created, unsubmitted order behind. The worker does not call
  `po_cancel`; the claim reports the `po_id` when it knows it.
- The shape of a successful `po_create` result is not in the interfaces document. The worker looks for `po_id` at the
  top level or under `purchase_order` / `po` / `result`, in structured content, then in a JSON text block.
- The coordinator's observations are `self_reported`: they are what the coordinator says it saw.
- The state history served to the observer is kept by the worker's executor, at most 64 entries per task, in
  memory. A worker that lies about its own states is not detected by reading them; an illegal or inconsistent
  account is.
- The worker source is not type-checked (no compiler installed).
- Run only against the stubs in `tests/support.py`. Not yet run against `services/authz` and `services/erp_mcp`.
