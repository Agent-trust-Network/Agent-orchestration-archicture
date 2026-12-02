# INT-01 Read-only versioned assurance API (with INT-02 envelope and INT-03 chain check)

Revised 2026-12-02 after the independent consolidation review (`../09-independent-review.md` B3, M1, M6, M7, M10, m9, m13). Everything marked **[M]** is a Design Lab proposal for the owner to accept or replace.

| Field | Value |
|---|---|
| Type | Integration |
| Priority | P0 for any real data in the interface; nothing ships beyond loopback under this ticket |
| Status | Blocked: CP-T42, CP-AR1 (founder AR-1, AR-10), INT-14, CP-SCRUB, and approval of this contract and its security model by the Core Platform and Security owners. The directive of 2026-12-02 forbids implementing the API before that approval |
| Security-sensitive | Yes (new read path to sealed evidence; trust boundary RD-06; a script-capable origin next to write routes; report fields) |
| Implementer | platform-engineer |
| Independent reviewer | security-engineer for S1–S3; independent-reviewer for the contract; sdet writes the negative tests. None of them is the implementer |
| Branch from / worktree | `main` after CP-AR1 merges; branch `cp/int-01-read-api` |
| Permitted paths | `control_plane/` (read listener, routes and tests only), `contracts/` (envelope schema) |
| Depends on | CP-T42, CP-AR1, INT-14, CP-SCRUB; canonical roadmap change 5 also places this behind EA-T26 (founder decision D-DL1 would relax that to EA-T26 step 1) |
| Complexity | Large |

**User and job.** An operator who ran an agent on a registered task and wants to read the verifier's report, with its limits, in an interface instead of text files. No customer evidence: the need is inferred from the product thesis.

**Problem and evidence.** `control_plane/server.py` serves HTML and `/raw/run/{id}/{file}` as text; `/raw/run` reads files without the seal check (119–123, at `16b6918`). There is no JSON, no version, no machine-readable integrity answer. The same server has state-changing form routes (129–163, 235–277). Specification and limits: Design Lab `docs/contracts/08`, `10`; closure `03` (map), `04` (security).

**Current code status.** Not started. `app.read_run_file` (578–592), `store.verify_chain` (155–187), the RD-06 peer-uid check and the Host check exist and are reused. Their limits are listed in closure `04` S1 and S3 and are part of this ticket's problem, not background.

**Goal.** A read listener **with no state-changing route** [M] that serves, GET only, `/api/v1/meta`, `/docs/{kind}[/{id}]`, `/runs/{id}/files/{name}`, `/runs/{id}/manifest`, `/events`, `/chain` and one named build of the interface, each API answer as `{api_version, contracts_version, schema_sha256, chain_ok, data}` [M], under the peer-uid and Host rules of today's server. Fields folded in: card signature status verbatim (Design Lab INT-09), reviewer identity object with `authenticated: false` (INT-11), `run_ack` documents (INT-16), `review.bound_to_gate` [M] (replaces the interface's `RULE_BOUND`). **Non-goals.** Any write. Any route beyond 127.0.0.1. Reader authentication (required before that). Signed reports. New verifier fields (RC-15 to RC-19).

**Open design question to answer in this ticket before coding.** The control plane holds no task id of its own (closure `03` row T4). Either it records one independently at run start or at seal, or the API states no task binding and slice case 4a waits for the integrity manifest.

**Affected contracts and consumers.** New: API envelope schema under `contracts/`. Consumers: Design Lab `ControlPlaneHttpStore`; later DEV-01. No report field changes, so the evidence-integrity manifest is not affected; the Design Lab contract gains the identity object and signature status.

**Trust boundary.** Two things must not move. (1) An agent uid cannot read run files through any path this ticket adds, including a proxy. (2) Script served to a browser cannot reach a route that changes the store. The API states who wrote each item and upgrades nothing (closure `04` S4). Known limit carried forward: RD-06 does not refuse other local users (AR-2).

**Acceptance criteria**
- Given the serving configuration in the run book, when each of S1-a to S1-k (closure `04`) is executed through the browser-facing address, then each has the stated result. S1-i (no request from the interface's origin can change the store) and S1-j (the build runs under the stated policy) are mandatory.
- Given the run-file allowlist, then it is an inclusion list, every name on it is in the seal, and `spec.json`, `binding.json`, `execute_result.json`, `progress.jsonl`, `window.json` and `expected_worker.json` are not on it unless the owner seals and justifies them.
- Given S3-a to S3-h (closure `04`), then each has the stated result; in particular a deleted sealed file is 409 and not "not written", a `lost` run has a defined answer, and while the chain is not ok every document and file is answered as not intact.
- Given a file the run never wrote, then the run's manifest lists it as not written; no route answers 404 or `data: null` for it.
- Given the `/docs` routes, then `agent_launch` is not served; `run.agent_uid`, `run.artifact_binding.agent_process`, `agent.source_dir` and `artifact_record` paths are not in any response; filters are limited to a named list of keys; evidence `records` and `snapshot.json` are returned only by a separate route that summary screens do not call (handoff B6).
- Given any non-GET method on the read listener, then 405 and the data directory hash is unchanged.
- Given a review, acknowledgement, promotion, event actor or `created_by`, then the identity is `{name, authenticated: false, method: null}` and never a bare string.
- Given the Design Lab **at the UI-01 commit that maps these shapes**, when its HTTP-versus-fixture parity test runs against a seeded real server, then it passes.
- Given the legacy `/raw/run` route, then it is closed or behind the same allowlist and sealed read.

**Negative and adversarial tests.** Written by sdet and seen to fail first; pre-registration file `control_plane/tests/PREREG-INT-01.md`: agent uid through the proxy hop; `Host` rebinding; a page on the interface's origin posting to each legacy write route with a harvested CSRF token; path traversal in `{name}`, `{id}` and static paths; oversized id; HEAD; a run file edited together with its `records_sha256` entry; a deleted sealed file; a crashed run with no seal; eleven altered documents; events beyond 200; every seeded secret value searched in every response.

**Verification commands.** `tools/quality/verify.sh`; `python -m unittest discover -s control_plane/tests -t .`; in the Design Lab: `npm run typecheck && npm run test:unit && npx playwright test --trace off`.

**Rollout and rollback.** The read listener is off unless the control plane is started with an explicit flag. Roll back by removing the flag.

**Out of scope.** INT-07 (writes), INT-12, CP-T02, anything signed.

**Definition of done.** All acceptance criteria and negative tests pass at one named commit; a written security review by someone who did not build it shows no open High; the open questions of closure `03` §7 that touch this API have written answers; the Design Lab's first-slice cases (closure `06`) pass against it.

**Evidence of completion.** _None yet._
