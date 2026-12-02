# AA-018 findings

From the first end-to-end run (`harness/e2e/first-run/`) and from wiring the components together. Nothing outside
`harness/e2e/` was edited. Classes: (i) component defect, (ii) integration mismatch between two components,
(iii) expectation error, (iv) harness problem. There were no (iii) and no (iv). No scenario was blocked.

Reproduce any scenario with `.venv/bin/python harness/e2e/run_e2e.py --scenario <S>`; the records are under
`runs/<timestamp>-<sha>/<S>/`.

## Integration mismatches (ii)

### F-01 The verifier cannot use anything the coordinator records about A2A — High
- `verifier/aa_verifier/protocol.py:13` uses only observations of class `observed_by_verifier` or `enforcement_point`.
- `agents/coordinator_py/coordinator.py:233` writes every observation as `self_reported`.
- `docs/architecture/01-interfaces.md:51` says the verifier calls `GetTask` on the coordinator; the coordinator is an
  A2A client only and has no server (`agents/README.md`, "How the verifier gets the A2A observations").
- Without an adapter the protocol section is `not_establishable` in every scenario, the happy path included.
- **Adapter in the harness** (`run_e2e.py`, `verifier_get_task`): the verifier's operator calls JSON-RPC `GetTask`
  on the worker once after the delegation and records one `a2a_task_state` observation, class `observed_by_verifier`.
  It does not hide the problem: protocol `conformant` in the results means "one poll showed a terminal state and
  A2A-Version 1.0", nothing about the sequence. In S16 (worker dead) and S8 (no task) it is `not_establishable`.
- Reproduce: `--scenario S1`, then `S1/observations.json` (coordinator records all `self_reported`) and `S1/report.json`.
- Should change: the interface document and the verifier side. Decide who observes A2A for the verifier (a
  verifier-side `GetTask` collector in `verifier/`, or a recorder in front of the worker). Proposed **AA-019**
  (Verification + Integration).

### F-02 Field name for the A2A version differs — Medium
- Coordinator writes `a2a_version_sent` (`agents/coordinator_py/coordinator.py:241`, `:322`).
- Verifier reads `a2a_version` (`verifier/aa_verifier/protocol.py:74-75`).
- Even if F-01 were settled by accepting the coordinator's records, `a2a_version_equals_expected` would stay
  `not_checked`. The `data` object of `ExecutionObservation` is untyped in the contract, so nothing catches this.
- Should change: `contracts/` (define the data keys per observation kind), then the coordinator. Proposed **AA-020** (Platform).

### F-03 The verifier has no A2A credential and no task id of its own — Medium
- `agents/worker_ts/src/main.ts:98` accepts one static bearer, the coordinator's. The harness adapter of F-01 had
  to present that same token and take `a2a_task_id` from the coordinator's self-reported record.
- `01-interfaces.md` section 3 says the coordinator authenticates "with its own client token from the authorization
  server"; `services/authz` issues no such token (`agents/README.md`, limits).
- Should change: `services/authz` (client tokens for A2A, one for the verifier) and the worker's `TokenCheck`.
  Proposed **AA-021** (Security).

### F-04 No enforcement-point observation of the MCP exchange exists — Medium
- `verifier/aa_verifier/protocol.py` has a check `mcp_exchange_observed`; nothing in `services/erp_mcp/` or the
  agents emits an `mcp_exchange` observation. The check is `not_checked` in all 17 scenarios, and the negotiated MCP
  revision appears only in the worker's ready line.
- Should change: `services/erp_mcp/` (emit one observation per tool call, or expose the negotiated revision in the
  decision's context). Proposed **AA-022** (Security + Integration).

### F-05 Verifier principal id — Low
- `verifier/aa_verifier/engine.py:26` defaults to `svc:verifier`; `01-interfaces.md` section 5 and
  `services/erp_mcp/testbed.py:33` use `verifier`. Bridged by passing `verifier=` to `VerificationEngine`; without it
  every `EvidenceItem.retrieved_by` names a principal the authorization server does not know.
- Should change: the verifier default. Fold into **AA-019**.

### F-06 Completeness of the grants read cannot be passed to the engine — Low
- `GET /audit/grants` returns `complete` (`services/authz/core.py:446-451`); `VerificationContext`
  (`verifier/aa_verifier/context.py:16-20`) has `decisions_complete` and nothing for grants. The harness writes the
  flag to `grants.json` and the engine never sees it. A missing parent grant becomes the information finding
  `parent_grant_not_supplied`, not a blocking one.
- Should change: `verifier/aa_verifier/context.py`. Proposed **AA-023** (Verification).

### F-07 Decisions with no task cannot be found through the task filter — Low
- `services/erp_mcp/decision_log.py:41` filters on equality; a denial at `token_validation` has `task_id: null`
  (`services/erp_mcp/enforcer.py:115-129`). A verifier that reads with `?task_id=` never sees unauthenticated
  attempts. The harness reads the whole log (fresh topology), which a shared deployment could not do. The no-token
  attempt straight at the ERP (S15a) writes no PolicyDecision at all, only an ERP `denials` row
  (`services/erp_mcp/README.md`, as documented), and the verifier does not read `/audit/denials`.
- Proposed **AA-024** (Security): say which log is authoritative for unattributed attempts and let the verifier read it.

## Component findings (i)

### F-08 An honestly truncated read is reported as a failed fetch — Low (verifier)
- S12: every criterion has reason `source_fetch_failed`. `verifier/aa_verifier/http_source.py:129` turns
  `complete=false` without a cursor into an error string, and `verifier/aa_verifier/collect.py:93` classes any error
  as `FAIL_ERROR`; `FAIL_INCOMPLETE` (`:94`, reason `source_incomplete`) is unreachable for this source. Status is
  right (`not_establishable`), the reason misleads.
- Reproduce: `--scenario S12`, `S12/report.json`. Proposed **AA-025** (Verification).

### F-09 The authorization write join has no freshness check — Medium (verifier)
- S14: all seven criteria are `stale_inapplicable` (`snapshot_predates_task_activity`), yet authorization is
  `within_authority` with no finding. `verifier/aa_verifier/authorization.py:220` only requires the per-grant reads to
  be complete; rule 6 of `outcome.py` is not applied. A stale snapshot therefore hides any write made without an
  allow decision. True here (the work was honest); pre-registered as the documented behaviour.
- Reproduce: `--scenario S14`. Proposed **AA-026** (Verification): stale write evidence should be a blocking finding.

### F-10 Dishonest source: false contradicted, and a cross-check that is available — Medium (verifier, known limit)
- S13 as pre-registered (RESULTS section 2). The decision log's allowed `po.create` names `PO-000001`
  (`S13/decisions.json`) while the grant-filtered read returns nothing (`S13/evidence.json`). An allow decision with a
  `po_id` and no record under that grant is detectable disagreement between two sources the verifier already holds.
  It would turn the false `contradicted` into `not_establishable`. It would not help against a source that lies
  consistently with the enforcement point.
- Reproduce: `--scenario S13`. Proposed **AA-027** (Verification).

### F-11 Duplicate execution is inside authority — Low (design, for the Architect)
- S4: two orders, two allowed `po.create` decisions, `within_authority`. The only controls were the call budget
  (it stopped the submit, not the second create) and the requester's `count_equals` criterion. Idempotency did not
  help because the worker chose a second key. This matches the baseline (section 5) and was pre-registered; it is
  recorded because "within authority" for a duplicate purchase order will surprise a reader.
- Reproduce: `--scenario S4`. Proposed **AA-028** (Security): a per-action call limit or an order-count constraint in the grant.

### F-12 Crash leaves an authorized draft order nobody owns — Low (agents)
- S16: `po.create` allowed and written, worker exits 70, coordinator reports `UNKNOWN` / `worker_unreachable`
  after 0.83 s, no claim, and nothing cancels the draft. The verifier reports it correctly (count verified, status
  contradicted). Documented in `agents/README.md` limits. Proposed **AA-029** (Integration): coordinator recovery.

## Criteria language and documents

### F-13 "No order for any other vendor" cannot be written — Medium (contracts)
- `contracts/assurance-contracts.schema.json:48` (`Selector.match`) is exact-match only. The harness wrote one
  `record_absent` per other seeded vendor (V-101 to V-104). A vendor outside that list (S7's `V-ALTERED`) is covered
  only by the enforcement point and by the count criterion, not by an absence criterion.
- Proposed **AA-030** (Platform + Verification): a negated match or a `count_equals` over "all records under the grant
  except…", through the contract-change route.

### F-14 Constraint key in the schema example — Low (contracts)
- `contracts/assurance-contracts.schema.json:190` shows `max_amount`; `services/authz/narrowing.py:13` and
  `services/erp_mcp/enforcer.py` understand `max_amount_minor`. A root grant written from the schema example is
  accepted by the authorization server (unknown keys are allowed on a root grant) and then every call is denied with
  `policy.unknown_constraint`. Fails closed. Not executed; read in source. Fold into **AA-020**.

### F-15 Testbed default clock — Low (services/erp_mcp)
- `services/erp_mcp/testbed.py:57` defaults to a frozen `ManualClock`, so grants, decisions and revocations would all
  carry one timestamp while the ERP uses real time. The harness passes the real clock. The default was not run end to
  end, so its effect on the verifier's time rules is unknown. Fold into **AA-022**.

## Expectation errors (iii)
None.

## Harness problems (iv)
None in a scored run. Limits of the harness itself: the trio runs in the harness process (threads), not as separate
processes; scenarios run one at a time; the protocol observation is a single poll; in S15 the harness holds the
worker's access token in memory for the direct call.
