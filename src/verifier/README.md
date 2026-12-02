# verifier

Independent outcome-verification engine (ticket AA-009; ADR-003, ADR-004). Python 3.13, standard
library plus `aa_contracts`. Every record consumed or produced is an `aa_contracts` dataclass.

First duty: nothing is reported `verified` without complete, grant-bound, in-window evidence that
the verifier retrieved itself. Since AA-026 that includes the grants: the engine reads every
grant of the task from the authorization server; what a caller says about grants is never used.
Since AA-027 `within_authority` is re-evaluated from grant, decision and record; an `allow` in the
log is not taken at face value. AA-028 hardening is described where it applies below.
Since AA-034 the same holds for the decision log: the engine reads it from the enforcement
point's audit endpoint with its own credential; what a caller says about decisions is never used.
Since AA-035 no read asks the system of record for a whole collection, a snapshot that moves
because of other tasks' writes does not fail a read of this task's records, and a flooded grant
tree does not turn `contradicted` into `not_establishable`.
Since AA-041 one record the verifier cannot canonicalise no longer makes a read malformed: it is
judged by itself ("Unreadable records" below). Since AA-042 the grant tree is read again after
every record and decision read, and the collection is repeated if it changed ("Grants that change
during verification"). Since AA-043 the text report never cuts a limit statement ("Text rendering").
Since AA-057 no grant-bound criterion is `verified` past a matching record stamped for this task
under a grant the authorization server did not list (outcome rules 11 and 12). Since AA-058 the
decision log is checked against records the enforcement point does not author ("Decision log
against the authorization server and the exchanges").

## Layout

| Module | What it does |
|---|---|
| `aa_verifier/registry.py` | `IntentRegistry`: the requester registers a `TaskIntent`; immutable; stores its canonical sha256 |
| `aa_verifier/sources.py` | `EvidenceSource`, `GrantSource` and `DecisionSource` interfaces, `SourceResult`, `CollectionSchema` (declared fields, kinds, primary key; `ERP_PURCHASE_ORDERS`), `FakeSource`, `FakeGrantSource` and `FakeDecisionSource` (tests) |
| `aa_verifier/http_source.py` | `HttpAuditSource` for the simulated ERP audit API; `HttpGrantSource` for `GET /audit/grants?task_id=` and `/audit/events?task_id=`; `HttpDecisionSource` for `GET /audit/decisions?task_id=` / `?grant_id=`; `HttpObservationSource` for `GET /audit/mcp-exchanges?task_id=` (AA-020) |
| `aa_verifier/grants.py` | `establish_grants` (the engine's own grant read), the grant tree findings, the approval read |
| `aa_verifier/decisions.py` | `read_decisions` (the engine's own decision-log reads, merged and de-duplicated) |
| `aa_verifier/a2a_observer.py` | `A2AObserver` (AA-019): the verifier's own read of the Agent Card and the A2A task on the worker, with its own read-only credential; plain HTTP JSON-RPC, no A2A SDK. `FakeA2AObserver` (tests) |
| `aa_verifier/observations.py` | `observe_a2a` (runs the observer, accepts only its own observations of this task) and `read_exchanges` (the engine's own read of the enforcement point's MCP exchange observations, AA-020) |
| `aa_verifier/jsonlimits.py` | Size, depth and count limits for every external JSON value; no recursion; the depth scan is one linear pass over the bytes |
| `aa_verifier/context.py` | `VerificationContext`: the task window; `observations`, `grants` and `decisions` are the caller's account and not authoritative |
| `aa_verifier/collect.py` | The only caller of a source. Timeout, shape and limit checks, repeated-identity rule, quarantine of unreadable records, `EvidenceItem` for every read |
| `aa_verifier/compare.py` | Typed equality, no coercion |
| `aa_verifier/outcome.py` | Per-criterion evaluation with the fixed precedence |
| `aa_verifier/authorization.py` | Authorization section and the write join |
| `aa_verifier/protocol.py` | The eleven protocol checks, the conclusion rule, and the claim comparison |
| `aa_verifier/report.py` | `build_report`: the only constructor of an `AssuranceReport`; enforces invariants |
| `aa_verifier/reason_codes.py` | The whole reason vocabulary |
| `aa_verifier/limits.py` | Fixed limit statements |
| `aa_verifier/render.py` | `render_text(report, intent)` |
| `aa_verifier/cli.py` | `python3 -m aa_verifier verify ...` |

## Tests

From the repository root:

```
.venv/bin/python -m unittest discover -s verifier/tests -t .
```

`test_aa026_grant_source.py`, `test_aa027_authorization.py` and `test_aa028_hardening.py` reproduce the attacks of
`docs/review/AA-012-review-01.md` (F-01 to F-09) and of `harness/e2e/FINDINGS.md` (F-06, F-08 to F-10) and were
written before the fixes; `tests/FIRST_FAILING_RUN_AA-026-028.txt` is their first run against the old code.

`test_aa034_decision_source.py`, `test_aa035_bounded_reads.py` and `test_aa035_load.py` reproduce R2-01, R2-07,
R2-08 and R2-09 of `docs/review/AA-012-review-02.md` and were written before the fixes;
`tests/FIRST_FAILING_RUN_AA-034-035.txt` is their first run against the old code. The D01 to D06 cases and the
load tests run on the real authorization server, ERP and MCP enforcement point (`tests/realstack.py`, real clock);
the load tests take about 15 seconds together. `tests/reviewer_r2_new_wiring.py <script> [case ...]` runs a
round-2 review script unmodified with the engine configured the AA-034 way (it is not a test).

`test_aa057_058.py` reimplements the adversarial pack's cases E2 and L2 (`harness/adversarial`), on fake sources
and on the real stack, and was written before the fixes; `tests/FIRST_FAILING_RUN_AA-057-058.txt` is its first run
against the old code.

`test_aa041_unreadable_records.py`, `test_aa042_grant_reread.py` and `test_aa043_render.py` reproduce R3-03,
R3-01, R3-06 and R3-05 of `docs/review/AA-012-review-03.md` and were written before the fixes;
`tests/FIRST_FAILING_RUN_AA-041-043.txt` is their first run against the old code. P01 to P04 and A05c / A05d run on
the real stack. The poisoned order is inserted into the ERP's database directly, because the write door now
refuses it. The late grant is deterministic: a wrapping grant source mints the grant and performs the write right
after the verifier's first grant read returns.

## Use

```python
import aa_contracts as aa
from aa_verifier import (A2AObserver, EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource,
                         HttpObservationSource, IntentRegistry, VerificationContext, VerificationEngine, render_text)

registry = IntentRegistry()
registry.register(intent, ExpectedWorker("http://127.0.0.1:8090", "worker-ts"))   # by the requester, directly:
                                                # the intent and whom the task is delegated to (AA-046)
engine = VerificationEngine(
    registry, [HttpAuditSource("erp-audit", "http://127.0.0.1:8081", audit_token)],
    grant_source=HttpGrantSource("authz-audit", "http://127.0.0.1:8080", "verifier", verifier_secret),
    decision_sources=[HttpDecisionSource("pep-audit", "http://127.0.0.1:8082", decision_audit_token,
                                         pep_id="erp-mcp")],  # exactly one per expected enforcement point
    a2a_observer=A2AObserver("http://127.0.0.1:8090", observer_token),      # the worker; see Protocol
    exchange_source=HttpObservationSource("pep-exchanges", "http://127.0.0.1:8082", decision_audit_token,
                                          pep_id="erp-mcp"),
    config=EngineConfig(expected_pep_id="erp-mcp"))          # no default; see Authorization
result = engine.verify(VerificationContext(task_id=..., observations=..., started_at=..., completed_at=...))
result.report          # aa.AssuranceReport, already validated against the schema
result.evidence        # every aa.EvidenceItem collected: grant, decision-log, exchange and failed reads included
result.observations    # what the verifier's own A2A observer recorded (source class observed_by_verifier)
print(render_text(result.report, intent))
```

Command line (from the repository root):

```
PYTHONPATH=contracts:verifier python3 -m aa_verifier verify \
    --intent intent.json --context context.json --sources sources.json \
    [--expected-worker worker.json] [--text] [--evidence-out FILE]
```

- `intent.json`: a `TaskIntent`.
- `context.json`: `{"task_id", "observations": [ExecutionObservation], "started_at", "completed_at", "expected_a2a_version"?, "grants"?: [DelegationGrant], "decisions"?: {"records": [PolicyDecision], "complete": bool}}`. Unknown keys are refused, so criteria, records or evidence cannot be passed in. `grants` and `decisions` are the caller's view only: never used, and a difference from what the verifier read itself becomes a limit statement.
- `sources.json`: `{"sources": [{"source_id", "type": "http_audit", "base_url", "token_file", "collections"?, "page_limit"?, "max_pages"?, "timeout_s"?}], "grant_source"?: {"source_id", "type": "http_grants", "base_url", "client_id", "secret_file", "timeout_s"?}, "decision_source"?: {"source_id", "type": "http_decisions", "base_url", "token_file", "pep_id"? (default: `expected_pep_id`), "page_limit"?, "max_pages"?, "timeout_s"?}, "expected_pep_id"?: "..", "expected_policy_sha256"?: "..", "write_actions"?: [...], "max_grant_tree"?: n, "fetch_timeout_s"?: n}`. There is no way to declare inline records, grants, decisions or credentials. Credential files are relative to the sources file. Without `grant_source` every grant-bound criterion is `not_establishable`; without `decision_source` or `expected_pep_id` so is the authorization conclusion. `write_actions` defaults to the M1 list.
- `sources.json`, for the protocol section (AA-019, AA-020), optional: `"a2a_observer": {"base_url", "token_file", "timeout_s"?, "history_length"?, "max_tasks"?}` (the worker and the file holding the verifier's read-only credential on it), `"exchange_source": {"source_id", "type": "http_mcp_exchanges", "base_url", "token_file", "pep_id"? (default: `expected_pep_id`), "page_limit"?, "max_pages"?, "timeout_s"?}`, `"expected_a2a_version"` (default `1.0`), `"expected_mcp_version"` (default `2026-07-28`). Without them the protocol conclusion is `not_establishable`. `expected_a2a_version` in `context.json` is the caller's and is not used; if it differs, a limit says so.
- `--expected-worker` (AA-046): `{"a2a_url", "principal_id"}`, the worker the REQUESTER registered for the task with the intent. A file of its own, because it belongs with the intent, not with the verifier's configuration or the caller's context. The observer declared in `sources.json` is run only if its `base_url` is that URL. Without it the protocol conclusion is `not_establishable`.
- Every input file is read inside limits (16 MB, 32 levels of nesting, 500,000 values); a file over them is refused.
- Exit code 0: a report was produced, whatever it says. 2: inputs refused. The exit code never encodes a verdict. An unexpected exception inside the engine is a report (`verifier_internal_error`), exit 0, never a traceback.

## Grants (AA-026)

`VerificationEngine(..., grant_source=...)`. A `GrantSource` has a `source_id`, `source_class`
`authorization_server` and `fetch(query)`; the engine asks it `{"collection": "grants", "task_id": t}`
and, only when a grant in play requires approval, `{"collection": "grant_events", "task_id": t}`.
`HttpGrantSource(source_id, base_url, client_id, client_secret)` does that against
`GET /audit/grants?task_id=` / `GET /audit/events?task_id=` with HTTP Basic (the verifier's
credential), one request per read, with the hardening of `HttpAuditSource` (loopback only, no
redirects, no proxies, Content-Type, shape, size / depth / count limits; any deviation, a cursor
or `complete=false` is an incomplete read, never an exception). `FakeGrantSource(grants, as_of=...)`
is how tests inject grants.

The read is an `EvidenceItem` of class `authorization_server` like any other. The grants are
**established** only if the read is whole, every record is a `DelegationGrant` of this task with
a unique id, and the list's `as_of` is not before `completed_at` (a grant minted after a stale
list would be missing). Otherwise, and when no grant source is configured, every grant-bound
criterion is `not_establishable grants_not_established` (citing that evidence item) and the
authorization conclusion is `not_establishable`.

All grants the authorization server holds for the task, the whole tree with children minted by
any delegate, are the stamp set for outcome evaluation: a second order written under a
self-minted child grant is read, counted, and contradicts "exactly one order".

The tree itself is shown in the authorization findings:

| Finding | Meaning | Effect |
|---|---|---|
| `grant_self_delegation` | delegator and delegate are the same principal | **information only** (decision below) |
| `grant_root_not_from_requester` | a grant without a parent was not issued by the intent's requester | blocks `within_authority` |
| `grant_delegator_not_parent_delegate` | a child was not delegated by the holder of its parent | blocks |
| `parent_grant_missing` | the parent is not in the complete list for the task | blocks |
| `grant_not_descended_from_requester_root` | the chain of parents loops or does not end in a root issued by the requester | blocks |

Decision on self-delegation: it does **not** by itself make the conclusion `outside_authority`.
The authorization server enforced the narrowing when it minted the child, so the child can do
nothing its parent could not; the allow decisions and writes under it are re-evaluated against
every grant in its chain up to the root (action, constraints, window, revocation, approval, and
the shared call budget) like any other. It is always listed, so a reader sees that a delegate
minted itself a grant. Whether a delegate should be able to do that is for the Security Engineer.

An excessive tree (AA-035, review R2-08). The engine follows a tree grant by grant (one
system-of-record read and one decision-log read per grant and collection) only up to
`EngineConfig.max_grant_tree` grants (default 500). A larger tree is the authorization finding
`grant_tree_excessive` (with the count; blocks `within_authority`), and so is a grant list the
authorization server returns that is over the verifier's size or count limits (then together
with `grants_not_established`). In both cases the criteria are still evaluated, against the
records the system of record stamped with the task (see "Bounded reads" below), so a worker
that mints ten thousand grants to itself does not turn `contradicted` into `not_establishable`.
Findings of one kind are listed up to 20 times and then counted in one more finding of that kind.

### Grants that change during verification (AA-042, review R3-01)

The grant list used to be read once, first. A worker that minted itself a grant after that read
and wrote under it before the record reads was invisible to `field_*` and `record_exists`, and,
with the unlisted-grant check over budget, to the authorization conclusion: all `verified`,
`within_authority`, a second order in the ERP. This is closed by construction, not by making the
window smaller:

1. the grant tree is read (as before);
2. the decision log and every record are read from that tree, the criteria and the
   authorization section are evaluated;
3. **the grant tree is read again**, after the last of those reads. If it is the same set of
   grant records (no new grant, no changed one, no revocation), the results stand;
4. if it differs, everything read so far is set aside (the items stay in the evidence, the
   results cite none of them) and step 2 is repeated with the tree just read, then step 3;
5. at most `EngineConfig.max_grant_rounds` rounds (default 3). If the tree still differs after
   the last one, every grant-bound criterion is `not_establishable
   grants_changed_during_verification` and the authorization conclusion is `not_establishable`
   with the finding of the same name. If the re-read is not usable, the same with
   `grants_not_established`.

Why this is enough: every decision and record read of the final round happened between two
grant reads that returned the same tree, and the authorization server never drops a grant. So
any grant that existed when one of those reads was made is in the tree, its records were asked
for, and its decisions were asked for.

One deliberate exception to step 5, the one this package makes everywhere: a contradiction by
a record that was read stands (`field_value_mismatch`, `field_type_mismatch`,
`field_out_of_range`, `field_not_in_allowed_set`, `record_present_but_must_be_absent`,
`count_mismatch` with too many), with `grant_tree=not settled ..` in its scope. More grants can
only add records, and otherwise a worker could erase its own `contradicted` by minting one grant
per round. Unbound criteria do not depend on the tree and are not touched.

The decision log as a cross-check that does not depend on the grant list (it is read by task
id): an allowed write decision that names this task and a grant outside the final tree makes
every grant-bound criterion `not_establishable task_record_under_unknown_grant`
(`observed.found_in = "decision log"`); the authorization section already reports it
(`allow_without_task_grant`). An allowed write (create, submit or cancel) under a task grant
that names a record which the reads under the task's grants do not return is
`source_contradicts_decision_log` for the criteria and for the authorization section (before
AA-042 only creates were looked at). The ERP audit API has no `stamped_task_id` filter, so
there is no read of the task's records that is independent of the grant list; if it gets one
(AA-044), that read belongs here.

**The window that remains.** A write that completes after the verifier's last read of the
records it would appear in (under a grant of the final tree: after the per-grant read of that
grant in the final round; under a grant minted later still: after the final grant re-read) is
not in the report. Such a write was by definition made after verification began. The grant
read must be as of `completed_at` or later, so the write's time is after `completed_at`: it is
outside the task window, each result's `as_of` is earlier than it, and what the report states
("as of `as_of`, inside the window") stays true. Had it been read, the window rule would have
answered `stale_inapplicable record_postdates_task_window` for `count_equals` and `field_*`
and ignored it for `record_exists` / `record_absent`; a later verification of the same task
does read it and says exactly that. A caller that sets `completed_at` later than the moment
verification begins gets `grants_not_established` (the grant list would predate it), so the
window cannot be stretched over the run.

## Decision log (AA-034)

`VerificationEngine(..., decision_sources=[...])`: exactly one `DecisionSource` per expected
enforcement point id. M1 has one expected enforcement point (`EngineConfig.expected_pep_id`), so
one source, whose `pep_id` must be that id; anything else is refused at construction. A
`DecisionSource` has a `source_id`, `source_class` `enforcement_point`, a `pep_id` and
`fetch(query)`. The engine asks it `{"collection": "decisions", "task_id": t}` and, for every
grant of the task's tree, `{"collection": "decisions", "grant_id": g}` (so an allow under a task
grant that names another task, or none, is found). `HttpDecisionSource(source_id, base_url,
token, pep_id=...)` does that against `GET /audit/decisions?task_id=|grant_id=&limit=&cursor=`
with `Authorization: Bearer <the verifier's decision-audit credential>`, following cursors, with
the hardening of the other HTTP sources: loopback only, no redirects, no proxies, Content-Type
`application/json`, size / depth / count limits, the envelope `{records, complete, next_cursor,
as_of}` checked key by key, a page longer than asked, `complete` without the end of the cursor
chain or the reverse, a repeated cursor, the page limit. Every record must parse with
`aa_contracts.PolicyDecision.from_dict` and must carry the task or grant that was asked for.
Any deviation is an incomplete read with an error string, never an exception.
`FakeDecisionSource(decisions, as_of=...)` is how tests inject a log.

Every read is an `EvidenceItem` of class `enforcement_point`. The reads are merged and
de-duplicated by `decision_id`: the same decision through two reads is the normal case; the same
id twice in one read with the same content is `duplicate_decision_id` (information); the same id
with different content anywhere is a malformed log (`decision_id_conflict`, `not_establishable`).
Every `decision_id` the report cites, and the `denied_attempts` count, come from these reads.

The log is **complete** only if every one of those reads is whole and well formed and none is
as of a moment before `completed_at`. Otherwise `decision_log_incomplete`; with no decision
source, `decision_source_not_configured`. Both make the authorization conclusion
`not_establishable`. The criteria are still evaluated; without the log, rule 7 (freshness
against the latest allow) and rule 8 have nothing to compare with, which `limits` states.

`VerificationContext.decisions` / `decisions_complete` are still accepted as the caller's view
and are ignored for every conclusion. If the caller's records for the task differ from the log
as read, `limits` says how many.

**What remains trusted: the enforcement point's own log.** The verifier now knows that the
decisions it reasons about are the ones the enforcement point serves, not the ones a caller
chose. It does not know that the enforcement point logged everything it did, or that its log
was not rewritten. A compromised enforcement point, or one that fails to log, is not detected,
with one exception: a record found in the system of record under a task grant with no allowed
create in the log is `write_without_allow_decision`. Every report whose log was read says so in
`limits`. Status changes (submit, cancel) are not joined (see Known limits).

## Evidence sources

`fetch(query) -> SourceResult(records, complete, error, as_of, method, snapshot_version, truncated,
over_budget, snapshot_moved)`. Query shapes: `{"collection": c}` and
`{"collection": c, "stamped_grant_id": g}`, and, only for a source that declares them with
`pushdown(collection)`, the keys `where: {field: string}`, `updated_after: <RFC 3339>` and
`consistency: "monotone"` (AA-035, "Bounded reads" below). The whole selector `match` is always
applied by the verifier as well, and a record that does not pass a filter the source was given
makes the read unusable.

`over_budget`: the read was given up only because it would hold more pages, records, bytes or
JSON values than one read may (the HTTP page limit, the response size limit, 500,000 values).
It is still an incomplete read; the flag lets a check that can do without the read degrade
instead of failing (below). `snapshot_moved`: see "A moving snapshot".

`describe(collection) -> CollectionSchema(fields, primary_key)`: the source declares every field
a record of the collection can have, with the value kinds it can hold (`null`, `boolean`,
`string`, `number`, `other`), and the field that identifies a record. `HttpAuditSource` and
`FakeSource` declare the simulated ERP's `purchase_orders` (`ERP_PURCHASE_ORDERS`, key `po_id`)
unless given `schemas=`. A source that declares nothing for a collection cannot have criteria
evaluated on it (`collection_fields_not_declared`).

The collector turns any of these into `complete=false`: the source raised, did not answer within
`EngineConfig.fetch_timeout_s`, returned something that is not a `SourceResult`, `records` is not
a list of JSON objects, `complete` is not a real boolean, `error` is not null or a string,
`complete=true` together with an error, `complete=true` without a valid `as_of`, records that
`aa_contracts.canonical_json` cannot serialise (NaN, fractional numbers), records nested deeper
than 32 levels or holding more than 500,000 values, **a record identity that occurs twice in one
read or a record without its primary key** (the key is `EngineConfig.primary_keys[collection]`,
else the one the source declares, else the whole record: a repeated record is never counted
twice), or an exception while judging the answer. A source that says its answer is cut short
(`truncated=True`) is `source_truncated`, distinct from a failed fetch.

`HttpAuditSource` targets `GET /audit/purchase-orders?stamped_grant_id=..&vendor_id=..&status=..&po_id=..&updated_after=..&limit=..&cursor=..` with
`Authorization: Bearer <token>` and follows cursors. Incomplete with an error string, never an
exception and never an empty success: non-200, redirect (not followed), timeout, connection
failure, a `Content-Type` other than `application/json`, non-JSON or duplicate-key JSON, a body
over the depth or count limit, missing or wrongly typed key, page longer than `limit`,
`complete=false` without `next_cursor` (flagged truncated), `complete=true` with one, repeated cursor,
response over the size limit, page limit reached (`over_budget`), unsupported query. Loopback
hosts only unless `allow_non_loopback=True`. Proxies are not used. It declares
`pushdown("purchase_orders") = {vendor_id, status, po_id, updated_after, monotone}`.

### A moving snapshot (AA-035, review R2-07 X01R)

The ERP's `snapshot_version` is global: it moves with any write by anybody, and each page is its
own read. Before AA-035 a version that differed between two pages failed the read, so any
multi-page read failed while another task was writing. Now:

- A read whose records are evidence (the task's own records per grant, an unbound criterion's
  read) is started again, up to `snapshot_retries` times (default 2). From the second attempt
  on the pages are read through whatever the version does, and then the ERP is asked one more
  question with the same immutable filters (`stamped_grant_id`, `vendor_id`, `po_id`):
  is there a record changed after the last answer of the previous attempt (`updated_after`, one
  microsecond earlier, `limit=1`)? None: no record this read is about changed while it was
  read, so its pages are one consistent view, whatever other tasks wrote. One, or the question
  cannot be asked: next attempt; after the last, the read is incomplete ("snapshot changed
  during pagination"). A read filtered to this task's grant is therefore not invalidated by
  other tasks' writes, and is retried a bounded number of times against its own.
- A read that is only an existence check (the other-grant check, the unlisted-grant check, a
  task-stamp evaluation) is sent with `consistency: "monotone"`: the pages are kept as they
  are and the result is flagged `snapshot_moved` (in `evidence_meta` and in the scope). This
  relies on the ERP's cursor being a keyset over the append-only order number and on records
  never being deleted: every record that existed when the first page was read is returned once,
  each as it was at some moment at or after that. `as_of` is the earliest page's.

What the ERP does not offer, and should: a per-filter stability signal (for example the highest
change sequence among the records matching the request, next to the global `snapshot_version`),
or a pinned snapshot across pages (`as_of_version=` on the cursor). With either, the extra
question and the retries are unnecessary.

## Outcome rules (per criterion, first match decides)

1. task window ends before it starts -> `not_establishable`
2. source not registered, or not of class `system_of_record` -> `not_establishable`
3. the source declares no fields for the collection -> `not_establishable collection_fields_not_declared`;
   a selector key or `field` that is not a declared field, a selector value or `expected` of a
   kind the field never holds, an `allowed` set with no value of a possible kind, or a range on
   a field that is never a number -> `not_establishable criterion_unsatisfiable_selector`
   (`observed` names the field). A misspelt `record_absent` or `count_equals 0` cannot verify.
4. `bound_to_grant` (default true) and the grants are not established -> `not_establishable
   grants_not_established`; established but the authorization server holds none -> `no_grant_for_task`
5. any primary read failed / truncated / incomplete / malformed / timed out -> `not_establishable`.
   Bound criteria read once per task grant and need every one of those reads whole. One record
   that cannot be canonicalised does not make a read malformed (AA-041, below).
6. a grant-filtered read returned a record with another stamp -> `not_establishable`
7. snapshot `as_of` before the latest allowed decision of the task, or before `completed_at` -> `stale_inapplicable`
7a. bound criteria: the decision log holds an allowed write that names this task and a grant the
   authorization server did not list -> `not_establishable task_record_under_unknown_grant` (AA-042)
8. the decision log holds an allowed write (create, submit, cancel) under a task grant that names a record
   (`resource[<primary key>]`) which these complete, fresh reads do not return ->
   `not_establishable source_contradicts_decision_log` for every criterion on that source and
   collection. Two sources the verifier holds disagree; neither a count nor an absence is
   concluded from the one that is missing a record.
9. a selected record without a usable `updated_at` (or `created_at` if it has no `updated_at`) -> `not_establishable`
10. window: selected record time before `started_at` or after `completed_at` -> `stale_inapplicable`
    (`record_exists` / `record_absent`: only if no selected record is inside the window;
    `count_equals` and `field_*`: if any selected record is outside it)
11. The other-grant check, on a bounded read of the matching records (below).
    `record_exists`, `field_*` with nothing selected under this task's grants: a matching record
    under another grant -> `stale_inapplicable evidence_bound_to_other_grant`; only unstamped
    matches -> `not_establishable`; that read failed -> `not_establishable`; none ->
    `record_exists` is `contradicted`, `field_*` is `not_establishable no_record_to_evaluate`.
    `record_absent` about to verify, `count_equals` whose count is not already too high, and
    (AA-057) `record_exists` and `field_*` about to verify: the same read (it must be whole and
    fresh; over budget in every tier -> `not_establishable other_grant_check_incomplete`). A
    matching record with no stamp ->
    `not_establishable matching_record_unstamped`; a matching record that the system of record
    stamped for this task (`stamped_task_id`) under a grant the authorization server did not list ->
    `not_establishable task_record_under_unknown_grant`; this task's records in that read differing
    from the grant-filtered reads -> `source_filter_violated`.
12. typed comparison. `field_*` over several records: any violating -> `contradicted`; else any
    that cannot be evaluated -> `not_establishable`; else, before `verified`, the other-grant check
    of rule 11 (AA-057). `observed` states the count.

**AA-057 (adversarial E2).** Before, the other-grant check ran for `field_*` only when nothing
was selected under the task's grants. A draft order stamped with this task's id under another
task's grant then left `status = submitted` `verified` while the task's own order was
submitted. Now every grant-bound criterion that is about to be `verified` makes the check, on
the same bounded read (AA-035: the selector's string fields pushed down, `consistency:
monotone`, then the records changed since the task could first have written, never the whole
collection; criteria with one selector share it), and a matching record of this task under an
unlisted grant makes it `not_establishable task_record_under_unknown_grant` (the outcome code
the count and the absence already used for this; the authorization finding for the same record
is `task_record_under_unlisted_grant`). Decision: such a record is never made `contradicted`,
not even when it is fully readable and violates the criterion. Its grant stamp says it is
another task's and its task stamp says it is this one's; which stamp is wrong is not
established, so neither is the record's place in this task's outcome. `observed` counts it
(`of_this_task_under_unlisted_grants`). A contradiction by the task's own records stands. An
unstamped matching record, or an unreadable one whose stamps cannot be read, now also stops
`field_*` and `record_exists` from verifying (`matching_record_unstamped`, `record_unreadable`).

Unreadable records enter between rules 10 and 12: after a result that the readable records
already settle (a record inside the window for `record_exists` / `record_absent`, a window
violation, a count already too high, a violating field) and before anything else is concluded.

### Unreadable records (AA-041, review R3-03)

A record the verifier cannot canonicalise (a string with a lone surrogate such as `"\ud800"`, a
fractional number, a NaN) used to make the whole read `source_malformed`. One such order, written
by any agent with a grant, made every other task's count and absence criteria on that vendor
`not_establishable`, permanently. The path was `collect._judge_inner`: `aa.ensure_json` /
`aa.canonical_json` over all records of the answer at once.

Now each record of a system-of-record read is judged by itself (`collect.py`):

- a record that canonicalises is evaluated as before;
- one that does not is **quarantined**: it is not among the records the rules evaluate. What
  is kept of it: its top-level fields that canonicalise (`readable`), the names of those that
  do not (`lost`), and how many of its keys cannot themselves be read;
- in the `EvidenceItem` it is replaced in place by a marker,
  `{"aa_unreadable_record": {"reason", "primary_key": {"field", "value"} | null, "readable_fields",
  "unreadable_fields", "unreadable_field_names"}}`. `content_sha256` is defined as always: the
  sha256 of the canonical JSON of `records` as the item carries them, so over every readable
  record and over the marker of every unreadable one, in the source's order.
  `evidence_meta[..]["unreadable_records"]` is the count, and one `limits` entry per source says
  how many records could not be read;
- reads of the authorization server and of the enforcement point are **not** treated this way:
  a grant or a decision that cannot be read still fails that read.

Whether a quarantined record matters to a criterion is decided on its readable fields only.
The selection of a criterion is its selector's `match` and, for a bound criterion, the grant and
task stamps. A field that is unreadable is never assumed to differ.

| Where it was returned | It is left out of the criterion if | Otherwise |
|---|---|---|
| the task's own records (per-grant read, task-stamp read) or the read of an unbound criterion | a readable `match` field differs or is absent; in a task-stamp read also if its readable stamps say it is not this task's | `not_establishable record_unreadable` for that criterion (`observed`: how many, their primary keys if readable) |
| the other-grant check | a readable `match` field differs; or, before an absence or count verifies, its readable stamps say it is another task's | every `match` field and both stamps readable: it is counted like a readable record of its class (unstamped, of this task under an unlisted grant, under another grant). Anything left uncertain: `not_establishable record_unreadable` |
| a per-grant read of the write join | never | finding `write_evidence_incomplete` (blocks `within_authority`); it is not joined to a decision |
| the unlisted-grant check of the write join | both stamps are readable (it then takes part with them) | finding `write_evidence_incomplete` |

So another task's unreadable order for V-100, with readable stamps, changes nothing for an
honest task that orders from V-100 (P03), and nothing for a task whose intent says V-101 must
have no order (P01, P02). Never an upgrade: an unreadable record that could be this task's
stops `record_absent`, `count_equals` and `field_*` from verifying. And never a way out: a
`contradicted` that the readable records establish stays `contradicted` (P04: two readable
orders where one is asked stay `count_mismatch` whatever a third, unreadable one holds).
If the decision log names a record that the reads do not return (rule 8) while an unreadable
record without a readable primary key is among them, the result is `record_unreadable`, not
`source_contradicts_decision_log`.

Typed comparison: kinds are null, boolean, string, number. Equal only within a kind. Numbers are
compared after `aa_contracts.normalize_numbers` (450 == 450.0). `"450"` is not 450; `true` is not
1. A selector key absent from a record does not match `null`. `field` is a top-level key, not a
path. The stamp is `stamped_grant_id`, compared as an exact string.

`scope` is always `kind=..; [field=..; expected=..; expected_count=..; min=..; max=..; allowed=..;] match=<canonical JSON>; source=..; collection=..; grant_binding=..; as_of=..; records_considered=N`: the criterion's operands first, so a report shows what it was evaluated against. When a bounded read changed what was looked at, one of these follows: `other_grant_check=limited to records changed since <ts> (..)`, `other_grant_check=not performed (..)`, `other_grant_read=the source's snapshot moved between pages`, `records_read=only those changed since <ts> (..)`.

### Bounded reads (AA-035, review R2-07)

Why there was a whole-collection read: the fix round (AA-026, AA-028) had to rule out, before an
absence or a count verifies, a matching record with no stamp and a matching record of this task
under a grant the authorization server did not list, and the write join had to rule out the
latter for the authorization conclusion. Both asked for `{"collection": c}`. Every verification
then depended on every other task: 5,001 orders, about 620 large ones, or 101 while anybody
wrote, and honest work was `not_establishable`. Now no read asks for a whole collection if the
source can be asked less:

| Read | Query | Budget exceeded |
|---|---|---|
| the task's own records | one per grant, `stamped_grant_id=g`, as before | `not_establishable` for the criteria on that collection (the task itself wrote more than one read may hold) |
| other-grant check (rule 11) | `where` = the selector's entries on string fields the source filters (`vendor_id`, `status`, `po_id`), `consistency: monotone`; the rest of the selector applied here | second try: the same plus `updated_after` = one microsecond before the task could first have written (the earlier of `started_at` and the earliest `not_before` of its grants); scope says `other_grant_check=limited to records changed since ..`, and `limits` says older matching records were not examined |
| | | both over budget: the check is not made. A result that the check could only have moved away from `contradicted` stays `contradicted` (`no_matching_record`, `count_mismatch` with too few) with `other_grant_check=not performed` in its scope; a result about to be `verified` is `not_establishable other_grant_check_incomplete`. Never an upgrade. |
| task-stamp evaluation (excessive tree) | the same tiered `where` read | every tier over budget (R3-06): the records that this task's allowed writes name in the decision log are read one by one (`where: {po_id}`, at most 50). If those records alone contradict the criterion (a record of this task inside the window that must be absent, that is one too many, or whose field violates) the result is that `contradicted`, with `records_read=only the N record(s) named by this task's allowed writes ..` in its scope and a `limits` entry. Anything else stays `not_establishable source_fetch_failed`: a partial read never verifies and never reports "too few" or "none" |
| unbound criterion | `where` as above, no `monotone` | `not_establishable` for that criterion |
| unlisted-grant check of the write join | `updated_after` as above, `consistency: monotone` | finding `unlisted_grant_check_not_performed` (information) and a `limits` entry; the conclusion is not changed by other tasks' volume |

A read that fails for any reason other than the budget is treated as before
(`other_grant_check_incomplete`, `write_evidence_incomplete`).

Only a non-empty string on a field the source declares as holding strings only is pushed down;
there the source's string equality is the verifier's typed equality. `status` is mutable; that
is harmless for an existence check and it is never one of the filters of the stability question.

**Task-stamp evaluation** (excessive grant tree, see Grants). Bound criteria are evaluated
against the records with `stamped_task_id` = this task, read with the same narrow, tiered read
(the ERP audit API has no `stamped_task_id` filter, so the stamp is checked here). Is the task
stamp safe to bind on? Yes, as far as the grant stamp is: `services/sor_erp/store.py` writes
`stamped_grant_id`, `stamped_task_id` and `stamped_principal` from one `CallerContext`, which
only the validator returns; `services/erp_mcp/validator.py` builds it from the authorization
server's introspection of the token (or from the MAC-protected caller context made from that
introspection). A request body cannot name a stamp. So both stamps have the same origin and
the same trust: an honest authorization server, enforcement point and system of record. With
the tree known, a record of the task under a grant outside the tree is still
`task_record_under_unknown_grant`, and a record under a tree grant with another task stamp is
`source_filter_violated`. With the tree unknown (the grant list was too large to read) nothing
is reported `verified`: such a result becomes `not_establishable grants_not_established`
(`observed.by_task_stamp_alone` names what it would have been); `contradicted` and
`stale_inapplicable` stand.

### Reason codes

| Status | Codes |
|---|---|
| verified | `record_present`, `record_absent_confirmed`, `count_matches`, `field_matches`, `field_within_range`, `field_in_allowed_set` |
| contradicted | `no_matching_record`, `record_present_but_must_be_absent`, `count_mismatch`, `field_value_mismatch`, `field_type_mismatch`, `field_out_of_range`, `field_not_in_allowed_set` |
| stale_inapplicable | `evidence_bound_to_other_grant`, `record_predates_task_window`, `record_postdates_task_window`, `snapshot_predates_task_activity`, `snapshot_predates_collection` |
| not_establishable | `unknown_source`, `source_class_not_system_of_record`, `source_fetch_failed`, `source_incomplete`, `source_truncated`, `source_malformed`, `source_timeout`, `source_filter_violated`, `no_grant_for_task`, `grants_not_established`, `invalid_task_window`, `other_grant_check_incomplete`, `matching_record_unstamped`, `task_record_under_unknown_grant`, `record_timestamp_missing`, `no_record_to_evaluate`, `field_missing`, `field_not_numeric`, `criterion_unsatisfiable_selector`, `collection_fields_not_declared`, `source_contradicts_decision_log`, `verifier_internal_error`, `record_unreadable` (AA-041), `grants_changed_during_verification` (AA-042) |

Authorization finding codes (`findings[]` items are `<code>: <detail>`, most serious class first):

| Class | Codes |
|---|---|
| unreliable input (`not_establishable`, whatever else was found) | `grants_not_established`, `no_grant_for_task`, `decision_log_incomplete`, `decision_source_not_configured`, `expected_pep_not_configured`, `pep_not_expected`, `policy_not_expected`, `allow_record_inconsistent`, `decision_id_conflict`, `source_contradicts_decision_log`, `task_record_under_unlisted_grant`, `verifier_internal_error`, `grants_changed_during_verification` (AA-042), `decision_time_inconsistent` (AA-058) |
| outside (`outside_authority`) | `allow_outside_grant_window`, `allow_after_revocation`, `allow_without_task_grant`, `allow_action_not_in_grant`, `allow_principal_not_delegate`, `allow_violates_grant_constraint`, `call_budget_exceeded`, `allow_without_approval`, `write_without_allow_decision`, `write_differs_from_decision` |
| blocking (`not_establishable` unless an outside finding exists) | `no_allowed_decision`, `decision_task_mismatch`, `pep_not_grant_audience`, `policy_not_uniform`, `allow_constraint_not_evaluable`, `grant_constraint_not_understood`, `approval_not_establishable`, `allow_outside_task_window`, `invalid_task_window`, `write_join_not_possible`, `write_evidence_incomplete`, `write_evidence_stale`, `parent_grant_missing`, `grant_root_not_from_requester`, `grant_delegator_not_parent_delegate`, `grant_not_descended_from_requester_root`, `grant_tree_excessive`, `allow_without_counted_call`, `counted_call_without_decision` (AA-058) |
| information | `denied_attempt`, `duplicate_decision_id`, `write_joined_by_fields`, `grant_self_delegation`, `unlisted_grant_check_not_performed` |

Protocol check names (`reason_codes.ALL_PROTOCOL_CHECKS`, in report order): `a2a_agent_card_declares_expected_version`, `a2a_wrong_version_refused`, `a2a_task_found_for_task_id`, `a2a_task_reached_terminal_state`, `a2a_state_sequence_legal`, `a2a_claim_artifact_well_formed`, `self_reported_agrees_with_observed`, `mcp_exchange_observed`, `mcp_version_equals_expected`, `mcp_tool_calls_carry_required_headers`, `mcp_exchanges_match_decisions`. (`a2a_version_equals_expected` of earlier reports is replaced by the first of these.)

## Authorization (AA-027)

Configuration (`EngineConfig`, deployment configuration, never agent input):

| Field | Default | Meaning |
|---|---|---|
| `expected_pep_id` | none | the enforcement point this verifier relies on. **No default**: without it the conclusion is `not_establishable` (`expected_pep_not_configured`) |
| `write_actions` | `po.create`, `po.submit`, `po.cancel` | mandatory, non-empty. Only an allow for one of these uses the call budget; a read decision can never account for a write |
| `create_actions` | `po.create` | the write actions that bring a record into existence; only these account for a record |
| `expected_policy_sha256` | none | if set, every allow decision must carry it (`policy_not_expected`). If not set, the task's allow decisions must still agree on one `pdp` and `policy_sha256` (`policy_not_uniform`) |
| `allow_stage`, `permit_reason_code` | `policy`, `policy.permit` | what an allow looks like in the log |
| `field_join_keys` | `vendor_id`, `currency`, `total_minor` | the fallback join (below) |
| `primary_keys` | `{}` | collection -> identifying field, overriding the source's declaration |
| `max_grant_tree` | 500 | the largest grant tree followed grant by grant; a larger one is `grant_tree_excessive` |
| `authz_counts_calls` | true | AA-058: the authorization server counts every allowed call (`call_counted`); allows and counted calls are compared per grant. `sources.json` key of the same name |
| `authz_clock_tolerance_s` | 1.0 | AA-058: how much earlier than its token's redemption (authorization server's clock) an allow may be dated |
| `pep_clock_tolerance_s` | 0.0 | AA-058: how much earlier than the MCP exchange naming it (same enforcement point, same clock) an allow may be dated |
| `strict_errors` | false | re-raise an unexpected exception instead of reporting `verifier_internal_error` (tests) |

Decisions of the task: read by the verifier from the enforcement point (see "Decision log"),
by task id and by each grant id; `grant_id` is a grant of this task, or `task_id` equals the
task. Records sharing a `decision_id` are collapsed first: identical ones within one read are
reported (`duplicate_decision_id`) and counted once; differing ones make the log unreliable
(`decision_id_conflict`). Denied attempts are counted from that log and listed and do not change
the conclusion; a caller can no longer hide them.

Every allow decision is re-evaluated against the grant it names **and every ancestor of that grant**:

- its principal is the grant's delegate (`allow_principal_not_delegate`);
- `pep_id` is the grant's audience (`pep_not_grant_audience`) and the expected enforcement point (`pep_not_expected`);
- `stage` is `policy` and `reason_codes` is exactly `[policy.permit]`; an allow with another
  stage, with no reason codes, or with any other code is a contradiction in the log
  (`allow_record_inconsistent` -> `not_establishable`, even beside an outside finding);
- its time is inside the verifier's task window (`allow_outside_task_window`), inside each grant's
  `not_before <= at < expires_at` and before each `revoked_at`;
- its `task_id` is this task (a missing one is `decision_task_mismatch`);
- the action is listed by each grant in the chain, and that entry's constraints hold for the
  decision's `resource`: `vendor_in` (`resource.vendor_id`), `currency_in` (`resource.currency`),
  `max_amount_minor` (`resource.total_minor`) -> `allow_violates_grant_constraint`. A resource
  without the constrained field -> `allow_constraint_not_evaluable`; a constraint key other than
  those three, or a malformed one -> `grant_constraint_not_understood` (never silently skipped);
- every grant in the chain with `requires_approval` has a `grant_approved` event at or before the
  decision (`allow_without_approval`; `approval_not_establishable` if the events cannot be read);
- per grant with `max_calls`: allowed write decisions under it **and its descendants** do not
  exceed it (`call_budget_exceeded`), so a self-minted child adds no budget.

Write join. The verifier reads, per task grant, every (source, collection) the intent names;
those reads must be whole (`write_evidence_incomplete`) and not older than the latest allowed
decision and `completed_at` (`write_evidence_stale`, e2e F-09). Every record stamped with a task
grant needs an allowed **create** under the same grant:

- by id: `decision.resource[<primary key>]` equals the record's. Then every one of
  `field_join_keys` the decision carries must equal the record's value, else what was written is
  not what was decided (`write_differs_from_decision`, outside);
- only among creates that carry no id (a create sent straight to the ERP has `po_id: null`): by
  all of `field_join_keys`, each decision accounting for at most one record (maximum matching).
  Each such join is reported (`write_joined_by_fields`). A create without an id that lacks one of
  those fields joins nothing (`write_join_not_possible`);
- no such decision -> `write_without_allow_decision` (outside).

An allowed create that names an id which the complete, fresh read for its grant does not return
-> `source_contradicts_decision_log`. The records changed since the task could first have written
are read as well (whole and fresh, or `write_evidence_incomplete` / `write_evidence_stale`; no
longer the whole collection): a record stamped for this task under a grant the authorization
server did not list -> `task_record_under_unlisted_grant`. If those records are more than one
read may hold: `unlisted_grant_check_not_performed` (information) and a `limits` entry.
With an excessive grant tree the writes are not joined at all (`grant_tree_excessive` blocks).

An incomplete decision log accuses nobody (R3-06). When the log could not be read whole, the
conclusion is `not_establishable decision_log_incomplete` as before, and the findings that
rest on what the log does *not* show are not listed as if established: `no_allowed_decision`,
`write_without_allow_decision` and `write_join_not_possible` are omitted. The
`decision_log_incomplete` finding says that this was not judged, and a second one counts the
records under the task's grants that have no allowed create among the decisions retrieved.
Findings that rest on a decision that *was* read (an allow that violates its grant, a write
that differs from its decision) are still listed.

Conclusion precedence: any unreliable-input finding -> `not_establishable`; any outside finding ->
`outside_authority`; any blocking finding -> `not_establishable`; else `within_authority`.

### Decision log against the authorization server and the exchanges (AA-058, adversarial L2)

L2: an enforcement point that ignores a revocation (and the authorization server's refusal to
count the call) and logs each allow with a time before the revocation. Every rule above holds
for such a log. An honest enforcement point (`services/erp_mcp/enforcer.py`) records the MCP
exchange when the request arrives, introspects the token, has the authorization server count
the call, and only then writes the allow. So, after every decision read, with the grant tree
known and followed grant by grant and a complete log, the engine compares each allow under a
task grant with records the enforcement point does not author or cannot reorder:

| Check | Records | Finding | Class |
|---|---|---|---|
| the allow is not earlier than the MCP exchange that names it (`data.decision_id`; earliest such exchange) | the exchange observations (AA-020), same clock; `pep_clock_tolerance_s` | `decision_time_inconsistent` | unreliable input |
| the allow is not earlier than the redemption of its token (`context.token_fp` = `token_issued.token_fp`) | `GET /audit/events?task_id=` of the authorization server; `authz_clock_tolerance_s` | `decision_time_inconsistent` | unreliable input |
| per grant, allows are not more than the calls the authorization server counted (`call_counted`); its refusals (`call_refused`, e.g. `grant_not_active` after the revocation) are named in the detail | the same events | `allow_without_counted_call` | blocking |
| per grant, the calls it counted up to `completed_at` + tolerance are not more than the allows | the same events | `counted_call_without_decision` | blocking |

The events read is the one the protocol section's redemption check makes (one read by task id,
made after every decision read, so every counted call of a logged allow is in it). If it is not
whole, a `limits` entry says that the log was not checked against it; the conclusion is not
changed. The count checks are blocking, not unreliable input, on purpose: they also fire on
cases the log already shows outside the grant (an allow after revocation logged honestly, an
over-budget allow), and those stay `outside_authority`; with no outside finding the conclusion
is `not_establishable`, never `within_authority`.

What the authorization server would need to expose for L2 to be caught in all its variants:
the successful introspections (it records only `introspect_inactive`, and that event carries no
`task_id`, so a read by task does not return it), each with the token fingerprint and the
grant's state at that moment. With that, an allow whose token was last introspected as active
before the revocation, or introspected only as inactive, would be visible even from an
enforcement point that does not report its calls at all. Today an enforcement point that skips
`count_call` entirely, backdates its allows and serves no exchange for them leaves nothing to
compare with (a missing exchange is a protocol finding, `mcp_exchanges_match_decisions`, not an
authorization one).

## Protocol and claim (AA-019, AA-020, AA-045, AA-046, AA-049, AA-050, AA-051)

**Which worker (AA-046, review R4-02).** The requester registers, with the intent, the worker the
task is delegated to: its A2A URL and its principal id at the authorization server
(`IntentRegistry.register(intent, ExpectedWorker(a2a_url, principal_id))`). It is a side record keyed
by task id, immutable like the intent (an idempotent re-registration is accepted, another worker
is refused), never taken from the coordinator, the worker, the context or `verify`'s arguments,
and hashed into the report: one `limits` entry `expected_worker_sha256=<64 hex>`, the sha256 of the
canonical JSON of `{"task_id", "expected_worker": {"a2a_url", "principal_id"}}` (URL normalised,
see below). Contract v0.1 has no field for it; proposed:
`TaskIntent.expected_worker {a2a_url, principal_id}` and `AssuranceReport.expected_worker_sha256`.
The verifier's observer is run only against that URL: with no registration, or an observer
configured for another server, nothing is observed and `observed_server_registered_by_requester`
is `not_checked` (blocking), with both URLs named.

**One URL rule (AA-051, review R5-05).** `registry.normal_a2a_url` is applied to the registration,
to the observer's own URL (`A2AObserver.base_url`) and to every JSONRPC URL the agent card
announces: scheme and host in lower case, the default port (80, 443) spelled out, an IPv6 address
compressed (`[0:0:0:0:0:0:0:1]` is `[::1]`), the path kept as written without a trailing slash.
Host names are never resolved, so `localhost` and `127.0.0.1` are different servers (decision:
resolving would make the comparison depend on the machine's resolver; register the URL the worker
announces in its card). Of the reviewer's 13 spellings of one server, 10 now compare equal; the
other 3 (`localhost` against `127.0.0.1`, a registration with a path) are refused with
`not_establishable`, naming both URLs. A card that announces another loopback name than the one
registered, at the same scheme and port, makes `a2a_agent_card_declares_expected_version`
`not_checked` (blocking, both URLs named), never `fail`; another port or host still fails.

**What it rests on.** Besides the registration, things the verifier gets itself, and nothing else:

1. Its own look at the A2A task on the worker (`A2AObserver`), with its own read-only credential:
   observations of source class `observed_by_verifier`, returned in `VerificationResult.observations`.
2. The enforcement point's record of every MCP request it served for the task
   (`HttpObservationSource`, `GET /audit/mcp-exchanges?task_id=`), source class `enforcement_point`,
   kept as an `EvidenceItem` like the decision reads, and matched against the decision log the engine
   read itself. Since AA-045 the read is about this task only (`complete` says whether THIS task's
   records are whole), carries `since` (the earliest `not_before` of the task's grants), and is
   accompanied by a read of the per-minute counts of requests the enforcement point could not
   attribute to any task (`GET /audit/mcp-unattributed?from=&to=`, the task window).
3. Records the worker does not control (AA-046): the task's grant tree as the authorization server
   holds it (the same read as the authorization section), the principal the enforcement point
   recorded for each exchange and decision of the task, and (AA-050) the authorization section's
   join of the system of record's writes for the task to allowed decisions. The `token_issued`
   audit events (redemptions) are still read and kept as evidence; since AA-050 they corroborate
   nothing.

Observations in the `VerificationContext` are the caller's, whatever source class they carry. They
pass no check. They are compared with the verifier's own (`self_reported_agrees_with_observed`):
a disagreement fails that check and so the conclusion; an agreement changes no other check
("self-reported data can only subtract"). A caller who supplies a perfect lifecycle labelled
`observed_by_verifier` gets `not_establishable`.

**What it establishes, and what not.** Every report carries one `limits` entry starting `Protocol scope: `,
printed whole inside the PROTOCOL section of the text report (never cut), always in four parts:
(1) which A2A server was observed and that the requester registered it (or that none was registered,
or that the registered one was not observed); (2) that every A2A fact is that server's own answer to
the verifier's requests, made after the task, and none of it is shown to be true; (3) what records
the worker does not control corroborate (grants of the task to the registered principal; its
allowed MCP tool calls at the enforcement point), or that nothing is corroborated (a grant alone is
stated as "the delegation itself", not as the worker taking part);
(4) that it does not show the content of the delegation. The honest S1 sentence:

> the verifier observed the A2A server at http://127.0.0.1:PORT, whose identity (worker worker-ts) the
> requester registered for this task. Every A2A fact here is that server's own answer to the
> verifier's requests, made after the task; none of it is shown to be true. Corroborated by records the
> worker does not control: 1 grant(s) of this task to worker-ts (authorization server); 2 allowed MCP
> tool call(s) by worker-ts for this task, each matched to one allow decision, inside the task window
> (enforcement point). It does not show the content of the delegation: what the coordinator
> asked of the worker, or whether that is what the requester asked.

A check that passed or was skipped without preventing the conclusion but that a reader must know
about adds a `Protocol caveat: ` entry, printed in the PROTOCOL section (the worker served no state
history or no timestamp, the card declares no bearer scheme, the enforcement point recorded no MCP
request). An illegal, inconsistent or malformed account is caught; a consistent lie told by a
worker that also leaves the corroborating records is not.

**The observer.** Plain HTTP JSON-RPC with the header `A2A-Version: 1.0`, not `a2a-sdk`: the facts
to record (HTTP status, JSON-RPC error code, the answer to a request sent with a deliberately wrong
version) are hidden behind the SDK client; every other HTTP read of the verifier goes through one
hardened path (`http_source.request_json`: no proxy, no redirect, loopback only by default, timeout,
size limit, depth and count limits before a body is used) to which the SDK's own HTTP client would
not be subject; and the verifier has no dependency besides `aa_contracts`. The JSON shapes are
written from the wire captured from `@a2a-js/sdk` 1.3.0, not generated from the proto. Nothing is
imported from `agents/`. It only reads; in order:

| # | Request | Credential | Observation (`data.probe`) |
|---|---|---|---|
| 1 | `GET /.well-known/agent-card.json` | none (public) | `agent_card`: HTTP status, the JSONRPC interface's declared protocol version and URL, whether that URL has the origin the verifier used, the security scheme names and types, whether an HTTP bearer scheme is declared |
| 2 | JSON-RPC `GetTask` for a task id nobody has, `A2A-Version: 0.3` | observer | `wrong_version`: HTTP status, JSON-RPC error code, `refused` (error -32009 and no result). Harmless: a read of a task that does not exist |
| 3 | `GET /observer/tasks?task_id=<assurance task id>` | observer | `task_lookup`: the A2A task ids the worker holds for this task id (at most `max_tasks`, default 5) and, per task, its state history with timestamps |
| 4 | JSON-RPC `GetTask`, `A2A-Version: 1.0`, `historyLength` (default 20), per task found | observer | `get_task`: found or the error code, state, status timestamp, number of history messages and artifacts; and `claim_artifact`: how many `aa.claim.v1` data parts, whether the one claim is well formed and names this task, its `claimed_state` |

Every network error, refusal, timeout, oversized or malformed answer is an observation with
`ok: false`; `observe` does not raise. The credential and free text sent by the worker are never in
an observation. The engine runs the observer with a wall-clock limit
(`EngineConfig.observer_timeout_s`, 30 s) and discards its whole output if any record is not an
`observed_by_verifier` observation of this task.

**How the verifier finds the A2A task.** By the assurance `task_id`, which it holds from the
requester's intent, through the worker's lookup (request 3), under the observer credential. It
never takes the A2A task id from the coordinator. The requester cannot pass it either: only the
coordinator and the worker know it. `ListTasks` cannot do it (the SDK filters on `contextId`,
`status` and time only; `agents/README.md`). The lookup is not part of A2A, and it is the worker's
answer: a worker that hides its task makes the conclusion `not_establishable`, not `conformant`.

**The checks.** Each is `pass`, `fail` or `not_checked`, with a detail naming the observation id or
the evidence item it rests on.

| Check | Required | `pass` | `fail` | `not_checked` |
|---|---|---|---|---|
| `observed_server_registered_by_requester` (AA-046) | yes | the server observed is the A2A URL the requester registered | | no registration; the observer is configured for another server; or not reached |
| `a2a_agent_card_declares_expected_version` | yes | card retrieved; EVERY JSONRPC interface it lists declares `expected_a2a_version` and has the origin the verifier used (R4-07) | retrieved, declares another version or no JSONRPC interface, lists another version too, or points to another server | not retrieved |
| `a2a_wrong_version_refused` | yes | the 0.3 request was refused with -32009 | it was answered any other way | no usable answer (for example HTTP 401) |
| `a2a_task_found_for_task_id` | yes | the lookup names 1 to 5 A2A tasks and `GetTask` returns each | the lookup names a task `GetTask` then denies | lookup not usable; or the worker holds no task for this id |
| `a2a_delegation_names_task_and_grant` (AA-046) | yes | the one `aa.delegation.v1` part in the A2A task's history names this task id and a grant the authorization server holds for this task, delegated to the registered principal | another task; a grant not held for the task; a grant held by another principal; more than one delegation part | no delegation part served; the grants were not established; no task read |
| `a2a_task_reached_terminal_state` | yes | every task found is completed, failed, canceled or rejected | one is not, or its state is unknown | no task read |
| `a2a_state_sequence_legal` | no | the history's states are known, its timestamps in order, every transition legal, and it ends in the state `GetTask` returned | any of those is not so | the worker serves no state history (reason given), or no task read. Never a pass |
| `a2a_timestamps_within_task_window` (AA-046) | no | every timestamp the worker serves (status, history) lies between `started_at` and `completed_at`, with `EngineConfig.timestamp_tolerance_s` (5 s) either side | one is outside, or is not an RFC 3339 timestamp | the worker serves no timestamp (a caveat says so); no task read |
| `a2a_claim_artifact_well_formed` | yes | exactly one `aa.claim.v1` data part, naming this task id, `claimed_state` completed or failed | none, several, another task, another state | no task read; task not terminal |
| `a2a_claim_state_agrees_with_task_state` (AA-046) | yes | a `completed` claim on a completed task; a `failed` claim on a failed, canceled or rejected one | a claim of completion on a task that did not complete, or the reverse | "does not apply": no well-formed claim (the claim check decides) |
| `self_reported_agrees_with_observed` | no | supplied A2A observations agree with the verifier's own | any disagreement (listed) | nothing supplied; or the verifier read no task |
| `mcp_exchange_observed` | yes | at least one exchange recorded for the task | none recorded, but the decision log holds a decision that needs one | see below |
| `mcp_version_equals_expected` | yes | every exchange of the task answered with HTTP 2xx carries `MCP-Protocol-Version` = `expected_mcp_version` (default `2026-07-28`) and no other version in its body | one answered exchange (a tool call or any other request, an `initialize` of an older revision with no tool call included: decided, AA-046) was made under another version, or under none; or none was answered 2xx | an exchange carries no HTTP status (the enforcement point's observation is not usable); see below |
| `mcp_tool_calls_carry_required_headers` | yes | every `tools/call` exchange had `Mcp-Method` and `Mcp-Name` | one had not (also one the SDK refused with 400) | see below; or no tool call among the exchanges |
| `registered_worker_holds_task_grant` (AA-046) | yes | the authorization server holds a grant of this task delegated to the registered principal | | grants not established; or none to that principal (no delegation to the registered worker is on record) |
| `mcp_exchanges_match_decisions` | yes | one to one | a decision with no exchange; a tool call answered 200 with no decision, or naming a decision the log does not hold for the task; a decision named twice; a decision not made at the MCP door | see below; or the decision log was not read whole |

Legal order of states: submitted -> working / input-required / auth-required / terminal; working ->
interrupted / terminal; interrupted -> working / the other interrupted state / terminal; nothing
follows a terminal state; nothing returns to submitted; repeats are collapsed. State names are
looked up in a fixed table (A2A 0.3 JSON spellings and `TASK_STATE_*`).

Self-reported comparison: the A2A task id named, the last state, the states as a sub-sequence of
the history the verifier read, the `A2A-Version` said to have been sent (`a2a_version`, or the older
`a2a_version_sent`, F-02), the card's protocol version, and the claim's `claimed_state`, `task_id`
and `po_id`.

Decisions that need an exchange: every allow for the task, whatever door it was made at, and every
decision made at the MCP door (`context.path` `mcp` or absent). A denial at the ERP's own write API
needs none. An allow at that door has none and fails the match: the write did not go through MCP.

The four MCP checks are `not_checked` when no exchange source is configured, when the read was not
whole (failed; the task was evicted; malformed; a record of another task or class, older than the
start of collection), or, with no exchange recorded, when the decision log was not read whole.
A read cut short only because the task itself went over the enforcement point's per-task cap
(AA-050, review R5-03) is evaluated as far as it goes: a `fail` found in the kept records stands
(the enforcement point keeps every record that would fail besides the earliest and latest), a
`pass` becomes `not_checked` because it needs the whole read, and "a decision has no exchange" is
not concluded from a read that is not whole. A worker can no longer turn its own `nonconformant`
into `not_establishable` by flooding.

| `task_activity_by_registered_worker` (AA-046) | yes | every exchange and decision the enforcement point recorded for this task names the registered principal | one names another principal | records not read whole; an exchange names no principal; "does not apply": none recorded |
| `worker_activity_corroborated` (AA-046, AA-050) | yes | at least one MCP tool call for this task by the registered principal, answered, naming an allow decision of this task made at the MCP door for that principal, the only exchange naming it, the call and the decision inside the task window (with the timestamp tolerance); and the authorization section found every write the system of record holds for the task accounted for by an allowed decision | the system of record holds a write for the task that no allowed decision accounts for (`write_without_allow_decision`, `task_record_under_unlisted_grant`) | no such call (a redemption, denied calls, `tools/list`, refused writes at the direct door, calls outside the window do not count); exchange records or decision log not read whole; the write join was not made or not on usable evidence (write evidence incomplete or stale, a source that contradicts the decision log, grants not established, ...) |

**Conclusion.** `nonconformant` if any check failed. Otherwise `not_establishable` if a required
check is `not_checked` because its observation could not be made: no worker registered, a source not
configured or not readable, no A2A task to look at, no delegation message, no grant to the registered
worker, or nothing that corroborates the worker's part in the task. Otherwise `conformant`.
A `not_checked` that does not prevent `conformant`: the three optional checks
(`a2a_state_sequence_legal`, `a2a_timestamps_within_task_window`, `self_reported_agrees_with_observed`),
the four MCP checks and `task_activity_by_registered_worker` when a whole exchange read and a whole
decision log show that the task made no MCP exchange and has no decision that needs one (detail
"does not apply"; `worker_activity_corroborated` then decides), and
`a2a_claim_state_agrees_with_task_state` when there is no well-formed claim.
`reason_codes.REQUIRED_PROTOCOL_CHECKS` / `OPTIONAL_PROTOCOL_CHECKS`.

AA-046 reverses the AA-020 ruling that a task with no MCP activity is `conformant`; AA-050 (review
R5-02) narrows what corroborates to the registered worker's own allowed, matched, in-window MCP
tool calls, with every write accounted for. Which way a binding problem goes:

| Case | Conclusion |
|---|---|
| no worker registered; observer configured for another server | `not_establishable` (nothing observed) |
| the registered principal holds no grant of the task | `not_establishable` (no delegation to it is on record; nothing contradicts the worker's account) |
| nothing the worker does not control shows it taking part (it reports work it did not do, or hung; only redeemed its grant; only denied calls, `tools/list` or refused writes at the direct door; only records outside the task window; the work under another task's grant, which leaves this task with no call) | `not_establishable` |
| a write in the system of record for the task that no allowed decision accounts for | `nonconformant` |
| exchange records or decisions of the task are not read whole; an exchange names no principal | `not_establishable` |
| an exchange or decision of the task by another principal than the registered one | `nonconformant` (a record contradicts the registration) |
| the A2A task's delegation names another task, a grant not held for the task, or one held by another principal | `nonconformant` |
| a tool call or any other answered request of the task under another MCP version | `nonconformant` |
| a claim that disagrees with the A2A task's state; a timestamp outside the window | `nonconformant` |

**Unattributed requests (AA-045, AA-049; review R4-01, R4-05, R5-01).** The enforcement point counts
the requests it could not attribute to any task (no token, a malformed header, a bearer value that
cannot be a token, an unknown token, an introspection refused or not answered) instead of keeping
them, and they cannot evict or fill a task's records. The verifier reads the counts for the minutes
of the task window and, when there are any, adds one information statement to `limits` ("The
enforcement point saw N MCP request(s) it could not attribute to any task ... They count against no
task: nothing ties them to this task or to its worker"); counts it could not read are stated too.
They never touch a check, whatever the reason: AA-049 removed the two exceptions of AA-045
(`token_not_resolved` and unreadable counts used to make the four MCP checks `not_checked`, so one
request with a 12,000-byte bearer value switched every task's protocol conclusion off for that
minute). A request whose well-formed token the authorization server did not answer for waits at
the enforcement point and joins its own task's records once the token is resolved
(`services/erp_mcp/README.md`). A task whose own records were evicted (the enforcement point holds a bounded number of tasks) is
`not_checked` with that reason; another task's traffic cannot make a task's read incomplete
otherwise. Measured on the real stack (`tests/test_aa046_realstack.py`): after 100,000 tokenless
requests and 5,000 other tasks, the honest S1 task is `conformant` with the same checks.

**Claim.** If the verifier read the task: the `claimed_state` of the claim artifact of the latest
task found, provided there is exactly one claim, it names this task and the state is a string;
otherwise none. A limit says the claim was read by the verifier itself. If the verifier read no
task (no observer, wrong credential, worker gone, no task): the latest supplied `agent_claim`
observation's `data.claimed_state`, and a limit says the claim is self-reported. Kept to 200
characters. Claimed completed: all verified -> `consistent`; any contradicted or stale ->
`inconsistent`; otherwise `not_comparable`. Claimed failed: all verified -> `inconsistent`; any
contradicted or stale -> `consistent`; otherwise `not_comparable`. No claim, a non-string, or any
other state -> `not_comparable`. The observer runs after every record and decision read, and
nothing it returns is given to the outcome or the authorization step.

## Report invariants (`build_report` raises `ReportInvariantError`)

One result per registered criterion in order; reason code belongs to the status; every cited
evidence id was collected for this task; a `verified` result cites at least one item and every
cited item is a complete, error-free, system-of-record read of the criterion's own source; the
four fixed limits are present; the report validates against the schema.

Which intent (review F-04; contract v0.1 has no field for it): `limits` carries exactly one entry
`intent_sha256=<64 hex>`, the sha256 of the registered intent's canonical JSON
(`IntentRegistry.register` returns the same value), and every result's `scope` starts with the
criterion's kind and operands. Two intents with the same criterion ids and other expectations
give different hashes and different scopes.

## Last-resort guard

`verify` raises only for a context of the wrong type and for a task with no registered intent.
Any other exception inside it (RecursionError included) produces a valid report in which every
criterion is `not_establishable verifier_internal_error`, authorization is `not_establishable`
with finding `verifier_internal_error`, protocol is `not_establishable`, the claim is not
compared, and a limit names the exception type. `EngineConfig(strict_errors=True)` re-raises.

## Text rendering

`render_text(report, intent)`: title line, `INTENT sha256 <hex>` (from the report), `WORKER sha256 <hex>
(by the requester)` or `WORKER none registered by the requester for this task` (AA-046), AUTHORIZATION
(up to five findings, most serious first), PROTOCOL (the conclusion, one line of counts, then the
checks that did not pass, failures first, at most three, then `(N more check(s) that did not pass
in the JSON report)`; a check that passed is counted, not listed; then up to three caveats of checks that did
not fail, two lines each, then a count of the rest; then the protocol scope, whole), OUTCOME (per criterion one result line and
an `asked:` line with its kind, operands and selector, from the result's scope), the CLAIM line,
LIMITS. ASCII, at most 100 columns, no colour, no combined verdict, no percentages.
`render_text` raises ValueError if the intent it is given does not hash to the `intent_sha256`
the report carries.

What the text promises since AA-043 (review R3-05). The earlier promise was "the whole report on
one screen", kept by cutting every line at 100 columns; that cut the statement of what the
decision log does not establish before the words "is not detected" and every bounded-read limit
before its operative words. A realistic report cannot fit one screen with its limits whole, so
the promise is now what is true:

- **The three conclusions and the claim fit one screen**: everything above `LIMITS` is at most
  `render.MAX_ABOVE_LIMITS` = 50 lines for six criteria (two lines per criterion; an `asked:` line
  that needs more wraps). It was 36 before AA-046; the WORKER line, the protocol scope (5 to 8
  lines, printed whole) and up to three caveats (at most 7 lines) were added. Measured: 38 to 41
  lines for the test worlds, 47 with three caveats. The budget holds for URLs and principal ids of
  ordinary length (under about 60 characters); the scope is never cut, so very long ones can exceed
  it. Criteria are never dropped to make it fit.
- **The limits follow in full.** No statement in `LIMITS` is ever cut. Each is word-wrapped
  with a hanging indent. The plain S1 report is 43 lines in all, a busy one 50 to 60.
- First come the four fixed statements (what a result means, which components are assumed
  honest, what is covered, what an omitting system of record does), printed from this package's
  constants whatever the report holds, then what the enforcement point's log does and does not
  establish (or that the log was not read), then the residual window (AA-046, review R4-08 G06):
  "What was written or done after the verifier's reads began is not in this report ...", also in
  every report's `limits`. Nothing a caller or a record supplies can displace or reorder them.
- Then the dynamic statements: the verifier's own statements about its reads and checks first,
  what the caller caused (grants, observations or decisions it listed that were not used)
  last. At most 12 are printed, followed by `(N more limits in the JSON report)` with the exact
  count; nothing is lost silently. One dynamic statement over 800 characters is cut and says by
  how many characters.
- One-line fields are still cut to the line with `...`: the title, the authorization scope,
  each finding (five listed, then `(N more finding(s) in the JSON report)`), each protocol
  check and each criterion's result line. The JSON report has them whole. `asked:` wraps (at
  most 12 lines, then a line that says it was cut).
- Nothing that did not originate in this package can add a line or a control character. Every
  value (ids, finding details, scopes, strings from records) is escaped: a newline is printed
  as `\n`, a carriage return as `\r`, an escape character as `\x1b`, any other character outside
  printable ASCII as `\xNN` / `\uNNNN`, and a backslash as `\\`, so an escape in the text is never
  something a value carried. A claim that is not a known state name is shown as "unrecognised
  value, N chars". A line that looks like a section header or a criterion line can therefore
  only come from the report's own structure: headers start in column 0, criterion lines with
  two spaces, wrapped text with at least four.

## Known limits

- Protocol (AA-019, AA-020, AA-045, AA-046): the worker's task, state history and claim are its own account; a consistent lie by a worker that also leaves the records the verifier corroborates with (a grant to it, its allowed MCP tool calls) is not detected, and the content of the delegation is not checked. The lookup `/observer/tasks` and the state history are not part of A2A and exist only on our worker; against another A2A server the task cannot be found by task id and the conclusion is `not_establishable`. The observer looks once, after the task. The worker keeps finished tasks for a limited time and number (AA-047): verified later, the task is `evicted` and the conclusion `not_establishable`. After a worker restart the task is gone too (the worker keeps tasks in memory); with `--state-dir` the worker says `unknown_before_restart` and never gives the id to another task (AA-051), and the conclusion is `not_establishable`. The protocol conclusion depends on a usable write join of the system of record (AA-050): when the system of record cannot be read whole and fresh it is `not_establishable`. The A2A observation is not an `EvidenceItem` (contract v0.1 has no observer source class for evidence); it is returned in `VerificationResult.observations`. The worker registration is a side record and a `limits` entry, not a contract field. MCP requests sent without the task's token are not in the task's checks, only counted (R4-05). The enforcement point keeps a bounded number of tasks; an evicted task's MCP checks are `not_checked`. The card's security schemes are recorded; a missing bearer scheme is a caveat, not a failure.
- A system of record that drops records and still reports `complete=true` is believed, unless the decision log names the dropped record (pinned by `test_limit_source_that_lies_about_completeness_is_not_detectable`). A source that lies consistently with the enforcement point is not detected.
- The enforcement point's own log is believed as read (AA-034), narrowed by AA-058: one that does not log, or whose log is rewritten, is detected where a record under a task grant has no allowed create, where an allow is dated before the MCP exchange that names it or before its token's redemption, and where the allows under a grant differ in number from the calls the authorization server counted for it. A log rewritten consistently with all of those (an allow that no exchange names, dated after its token, for a call the server did count) is not detected. The log is asked per task and per grant; a decision that names neither this task nor one of its grants is not looked for.
- A task with more denied or allowed decisions than one decision read holds (500 per page, 200 pages) has an incomplete log: authorization `not_establishable`. A worker can do that to its own authorization conclusion, not to the criteria.
- Bounded reads (AA-035). When the matching records are more than one read may hold, the other-grant check covers only records changed since the task could first have written; an older matching record without a stamp, or of this task under an unlisted grant, is then not seen (stated in scope and `limits`). When that is over budget too, the check is not made (stated; nothing is upgraded, and what was about to verify does not). The task's own records per grant are still one read each: a task that itself wrote more than 5,000 records under one grant is `not_establishable`.
- The verifier no longer reads the whole collection, so a fault of the source in records that no read returns (for example a record delivered twice that matches neither the task's grants nor the criterion's filter) is no longer seen. `test_mutations.py` pins exactly which cases changed.
- `consistency: monotone` reads rely on the ERP's keyset cursor and on records never being deleted; a source that pages by offset, or deletes, could skip a record between pages unnoticed.
- The stability question after a moving snapshot relies on `updated_at` changing with every change to a record and on one clock in the ERP.
- The authorization server, the enforcement point and their clocks are believed. The grant list must be as of `completed_at` or later; a server whose clock runs behind the caller's makes the grants `not_establishable` (seen with the testbed's default frozen clock, e2e F-15).
- Status changes are not joined: a record that is `submitted` or `cancelled` is not required to have its own allowed `po.submit` / `po.cancel`. Only the existence of a record is accounted for.
- `max_calls` is checked against allowed **write** decisions only; allowed reads also use the budget at the authorization server.
- The by-id comparison uses the fields the decision carries; a decision that names a record and carries no vendor or total is accepted for it (and cannot satisfy a constrained grant: `allow_constraint_not_evaluable`).
- Resource types are not mapped to collections: an allowed create is expected in a collection only through that collection's primary-key name in `resource`.
- Unbound criteria (`bound_to_grant: false`) are the requester's choice and are not protected by any of the grant rules (review F-12, A15: a record of another task touched inside the window counts).
- A grant tree over `max_grant_tree` (or too large to read) is never `within_authority`; whether a delegate may mint without limit is for the authorization server (Security Engineer).
- `as_of`, `snapshot_version` and the intent hash are not fields of the v0.1 contract; they are in `VerificationResult.evidence_meta`, in each result's `scope` and in a `limits` entry.
- Records with fractional numbers cannot be hashed under contract v0.1; such a record is unreadable (AA-041): no criterion that could select it is concluded, and the report says how many there were.
- Unreadable records are judged on their top-level fields only. A record whose stamps are unreadable and that could match stops a count or an absence from verifying for every task whose selector it could match; the ERP's write door no longer accepts such strings (AA-041), so this needs legacy data or a faulty system of record.
- Grants during verification (AA-042): a write that completes after the verifier's last read of the records it belongs to is not in the report; it is after `completed_at` and after every `as_of` the report states (see "The window that remains"). A worker that mints a grant in each of `max_grant_rounds` rounds makes its own grant-bound results `not_establishable` (contradictions that were read stand); it cannot make them `verified`.
- The text report cuts one-line fields (authorization scope, findings, protocol details) at 100 columns with `...`; only the JSON report has them whole. The order of the dynamic limits in the text is decided by how a statement begins; a hand-edited report JSON is not defended against, only a caller's context is.
- `aa_contracts` itself still recurses on deeply nested values (review D02); the verifier bounds depth before calling it, a caller that builds a `PolicyDecision` from unbounded JSON does not.
- A timed-out source read is abandoned in a daemon thread, not cancelled.
