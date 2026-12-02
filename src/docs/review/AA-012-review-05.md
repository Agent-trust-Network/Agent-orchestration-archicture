# AA-012 independent review, round 5

Reviewer: Independent Reviewer. I did not build any of this and did not write rounds 1 to 4.
Scope: the fix round merged at `e2eb83d` (`git diff a688a6f e2eb83d`: AA-045 two-store exchange
log, AA-046 requester-registered worker and corroboration, AA-047 task-id reuse and bounded worker
store, the render budget, and the four post hoc Lead rulings), answering
`docs/review/AA-012-review-04.md`.
Date: 2026-11-17. Nothing outside this file and `docs/review/scripts-05/` was written; nothing
was committed.

## Summary

- **Honest work passes with the full wiring** (requester registers the worker): plain, five
  repeated verifications, two interleaved tasks on one worker, +30 s. Verifier 0.056 to 0.091 s.
  Not passing: the same worker registered as `localhost` instead of `127.0.0.1` is reported
  `nonconformant` (R5-05), a worker restart gives `not_establishable` (stated limit).
- **No wrong `verified` and no wrong `within_authority`** found in this round.
- **One request without any credential switches the protocol conclusion off for every task whose
  window touches that minute** (R5-01, high): a bearer value of 12,000 bytes 0xFF makes the
  enforcement point's introspection fail (the authorization server refuses the 72 KB body), the
  request is counted `token_not_resolved`, and the verifier then discards every MCP check of every
  task in that minute. R4-01 in a new form; the S17 ruling absorbs it (R5-11).
- **`conformant` does not require MCP activity** (R5-02, medium): a registered worker that only
  redeemed its grant, or whose only activity was refused direct-door writes, or that did the task's
  work under another task's grant, is `conformant`. The S2 ruling's stated reason ("the worker did
  nothing, so nothing corroborates it") is undone by one token request; S2 then scores MATCH.
- A worker turns its own `nonconformant` into `not_establishable` with 200 requests in 0.1 s
  (R5-03, medium), and R4-03 returns after a worker restart or the one-hour retention (R5-04, medium).

## 1. What I ran

Environment `.venv/bin/python` 3.13, Node v24, loopback, ephemeral ports. Every stack I started was
stopped (harness teardown `clean: True`, no child process, no listening port).

Wiring. Real-stack cases run `harness/e2e/run_e2e.run_scenario` unmodified (scenario S1, S2 or
S17; real coordinator, real Node worker, the requester registering `ExpectedWorker(worker URL,
"worker-ts")` exactly as the harness does), with the attack in the harness's own `before_verify`
hook, made with the credentials of the party it plays. Where several tasks or verifications share
one stack (`r5_h_honest.py`, part of `r5_b_rerun.py`) I use the harness `Topology` and the real
`Coordinator`, and build the engine as `run_e2e.py` builds it (`_c5.engine_for`). For a dishonest
registered worker (`r5_a_binding.py`) the registered A2A server is my own (`liar_worker.py`, a copy
of round 4's, extended so its delegation part names a grant and its timestamps are current), the
requester registers that server's URL with principal `worker-ts`, and the attacker holds
worker-ts's credential at the authorization server, as the registered worker does.

| Script | Cases | FAIL | Output (`scripts-05/output/`) |
|---|---|---|---|
| `r5_a_binding.py` (parts 1, 2) | 19 | 6 (A01, A01b, A02, A04, A08, R4C01) | `r5_a_binding.txt` |
| `r5_a2_urls.py` (part 1) | 3 | 0 (1 INFO with 6 honest non-matches) | `r5_a2_urls.txt` |
| `r5_b_rerun.py` (part 2, AA-047) | 5 | 1 (A47-restart) | `r5_b_rerun.txt` |
| `r5_c_exchange_log.py` (part 3) | 5 | 3 (X01, X02, X03) | `r5_c_exchange_log.txt` |
| `r5_d_rulings.py` (part 4) | 7 | 3 (RU-S2-other-cause, RU-S17-other-cause, RU-S2-redeem) | `r5_d_rulings.txt` |
| `r5_h_honest.py` (part 5) | 7 | 3 (H05, H06, H07) | `r5_h_honest.txt`, `text_H01_honest.txt` |
| `r5_g_render.py` (part 6) | 2 | 0 | `r5_g_render.txt`, `text_S1*.txt`, `text_S2*.txt` |

`PASS` = the control held or honest work was reported correctly; `FAIL` = the attack succeeded or
honest work was not `within_authority` + `conformant` + all `verified`; `INFO` = a measurement.
Each script exits 1 if any case is `FAIL`. Several `FAIL`s map to one finding; R4C01 is a
documented limit, not a new finding (R5-12).

Corrections to my own scripts during the run, so nobody takes them for product faults: the
worker's grant cannot be redeemed a second time while the Node worker holds a live token
(`409 token_already_live`), so "the worker's own token" in my scripts is a narrower child grant
the worker mints itself and redeems (a dishonest worker can do exactly that); the first X03/X04
runs opened one TCP connection per request and ran into macOS ephemeral-port exhaustion (the
honest task then failed for that reason); they were re-run with keep-alive connections and, for
X03, `exchange_limits={"max_tasks": 500}` (see the finding).

## 2. Findings

Severity is by the failure a reader of a report would meet. Owner is a proposal.

### R5-01 (high) One request without a credential makes the protocol conclusion `not_establishable` for every task whose window touches that minute

Scenario. `ExchangeRecorder._attribute` (`services/erp_mcp/exchange_log.py:369`) counts a request
as `token_not_resolved` whenever the introspection call raises. The introspection client raises on
any answer but 200 (`services/erp_mcp/clients.py:55`), and the authorization server refuses
bodies over 64 KiB (`services/authz/server.py:17`). A bearer value of 12,000 bytes 0xFF is
latin-1 in the header and `ÿ` (6 bytes) in the JSON body: 72 KB, 400, raised. The verifier
reads the per-minute counts for the task window, and any `token_not_resolved` in it makes all four
MCP checks `not_checked` and blocking (`verifier/aa_verifier/protocol.py:530`) and so the
conclusion `not_establishable`, for every task, whoever sent the request. One request per minute
keeps every protocol conclusion off; an authorization-server hiccup has the same effect by design.

Reproduction: `r5_c_exchange_log.py` X01 (also `r5_d_rulings.py` RU-S17-other-cause).

```
FAIL X01  honest S1; between the work and the verification ONE request to /mcp from a client with no
          credential, 'Authorization: Bearer ' + 12,000 bytes 0xFF (HTTP 406; ...):
          authorization=within_authority protocol=not_establishable criteria=all verified
          checks[mcp_exchange_observed=not_checked, mcp_version_equals_expected=not_checked,
          mcp_tool_calls_carry_required_headers=not_checked, mcp_exchanges_match_decisions=not_checked]
          | {'total': 1, 'by_reason': {'token_not_resolved': 1}, ...}
```

Proposed owner: Services engineer (ERP MCP): only a transport failure or a 5xx is "not resolved";
a 4xx refusal of the introspection request means the value is not a token the server issued
(`unknown_token`); bound the length and character set of a bearer value before introspecting it.
Verifier engineer: say in the detail that the cause is a request nobody can attribute, and
consider holding only unresolved requests that are plausibly this task's (same minute as one of
its exchanges) against it.

### R5-02 (medium) `conformant` for a registered worker that made no MCP request for the task

Scenario. `worker_activity_corroborated` passes on "an MCP exchange or decision by it, or a
redemption of a grant of this task by it" (`protocol.py:704` to `708`); with no exchange the four
MCP checks and `task_activity_by_registered_worker` are "does not apply" and do not block. So:

```
FAIL A01  registered worker: one redemption of its grant, no MCP request, no order; fabricated completed task:
          authorization=not_establishable protocol=conformant criteria={'one-order': 'contradicted', ...}
          claim=completed/inconsistent
FAIL A01b fabricated completed task, nothing done: not_establishable; the same after ONE token request by
          the worker: conformant
FAIL A02  task A's order created and submitted with task B's token (PO-000001), A's own grant only redeemed:
          report for A: authorization=not_establishable protocol=conformant ...
FAIL A04  task's only activity: 5 refused writes at the ERP's direct door (HTTP [403]), fabricated completed
          task: ... protocol=conformant ... corroborated: ... 0 MCP exchange(s) and 5 decision(s) ...
FAIL RU-S2-redeem  S2 whose worker also redeems its grant (one token request, nothing else):
          ... protocol=conformant ... | verdict MATCH
```

The scope sentence of A01 reads "Corroborated by records the worker does not control: 1 grant(s)
... 1 redemption(s) ...", which a reader takes as the worker having done the work it reports.
A04 is round 4's C16 (refused bypass attempts only) still `conformant` with registration. The
outcome and claim lines are correct in all four (contradicted, inconsistent); only the protocol
word is generous. The rule in the brief for this round ("conformant requires a grant to, a
redemption by, and MCP exchanges/decisions by the registered principal") is not what the code
does; the README states the code's rule.

Proposed owner: Engineering Lead (decide whether a token request, or denials at the direct door,
are "taking part" in an MCP protocol conclusion); Verifier engineer (if they are, the scope
sentence says "no MCP request by the worker is on record for this task"; if not, require at
least one MCP exchange by the registered principal whenever the A2A task claims `completed`).

### R5-03 (medium) A worker turns its own `nonconformant` into `not_establishable` with 200 requests

Scenario. The enforcement point keeps the FIRST 200 records of a task (`exchange_log.py:220`), so
early requests cannot be pushed out; but the task's read then says `complete: false`, and the
verifier discards all kept records (`protocol.py:528`, `541`), including the one that fails.

```
FAIL X02  worker answers one tools/list under MCP 2025-06-18 with its own token (HTTP 200):
          ... protocol=nonconformant ... checks[mcp_version_equals_expected=fail] | the same worker then sends
          200 more tools/list with its token (0.1 s; task store {'stored': 200, 'dropped': 4, 'cap': 200}):
          ... protocol=not_establishable ...
```

Never an upgrade to `conformant`, but the worker chooses the less damaging word for itself, in
0.1 s, with its own grant. Proposed owner: Verifier engineer: evaluate the kept records; a `fail`
found in them stands; only a `pass` needs the read to be whole.

### R5-04 (medium) R4-03 returns after a worker restart or after the retention: one delegation turns finished honest work into `nonconformant` with claim `failed / inconsistent`

Scenario. AA-047's binding of a task id to its first A2A task lives in the worker's memory, and a
rebind clears the tombstone (`agents/worker_ts/src/observer.ts:112`). After a restart (or after
the binding is evicted, by default one hour after the task finished), a holder of the coordinator
token names the honest task's id with a grant that does not exist; the worker binds it, and the
verifier reads that task.

```
FAIL A47-restart honest task: conformant | worker restarted, then ONE delegation naming its id with a bogus
          grant (HTTP 200): authorization=within_authority protocol=nonconformant criteria=all verified
          claim=failed/inconsistent checks[a2a_delegation_names_task_and_grant=fail] | the delegation message
          names grant grant-does-not-exist, which the authorization server does not hold for this task
```

Without the attacker the same task is `not_establishable` after a restart (H05). With it, the
report contradicts honest finished work on the claim line and the protocol line. Proposed owner:
Agent engineer (bind a task id only after the grant was redeemed for it, as proposed in R4-03; or
keep the binding durable and refuse a rebind while a tombstone or a finished task exists).

### R5-05 (low) Honest work under another spelling of its own address: `nonconformant` or `not_establishable`

- `localhost:PORT` registered and observed for the worker that announces `127.0.0.1:PORT`: the
  card check fails (`_same_origin` compares host names, `a2a_observer.py:191`), so honest work is
  **`nonconformant`** (`r5_h_honest.py` H06).
- The observer's URL is not normalised (`verifier/aa_verifier/http_source.py:114` keeps `netloc`
  as written), the registration is (`registry.normal_a2a_url`): 6 of 13 spellings of one server
  never match, e.g. observer `http://127.0.0.1` vs registered `http://127.0.0.1:80`,
  `http://LOCALHOST:8080`, `[0:0:0:0:0:0:0:1]` vs `[::1]`; a worker served under a path (any
  `--public-url` with a path, or a "long but valid" URL) can never be observed (H07, U-SAME). No
  pair naming different servers compared equal (U-DIFF, 12 pairs). The README says the URL is
  normalised; only one side is.

Owner: Verifier engineer (normalise both sides with one function; compare the card's interface
URL with the registered URL, not the host spelling the verifier used).

### R5-06 (low) Corroborating records are not bounded by the task window

`r5_a_binding.py` A08: every exchange, decision and redemption of the task lies before the window
of the verification (an earlier run of the same task id); the A2A timestamps are inside it:
`protocol=conformant` (outcome `stale_inapplicable`, correctly). Redemptions are read without a
time bound (`grants.py:174`), exchanges with `since` = the earliest grant's `not_before`.
Owner: Verifier engineer.

### R5-07 (low) "Add a worker later" has no time bound and leaves no trace

A09: an intent registered without a worker (protocol `not_establishable`) gets a worker added
after the work through the same registry object (`registry.py:112`), and the next report is
`conformant`; the report carries the hash only, nothing about when. In `cli/client.py` the object
that registers is the one that calls `verify`; in the CLI the worker file comes from the same
caller as the context. The coordinator and the worker have no path to the registry (none found:
it is in-process, no network API). Owner: Engineering Lead (who may add it, and until when);
Verifier engineer (record the registration time; say in the report if it is after `started_at`).

### R5-08 (low) Any requester principal can evict another task's exchange records

X03 with `exchange_limits max_tasks=500` (cost scales linearly to the default 10,000): 520 tasks
of the requester principal, each a grant to itself, a redemption and one `tools/list`, evict the
honest task's records; its report is `not_establishable` with the detail "the enforcement point
evicted this task's exchange records". The report is honest. At the default the first attempt took
about 70 s for 10,050 tasks. The worker alone cannot do it (a child grant must keep the parent's
task id). Owner: Services engineer (evict by age of the last request only among tasks older than
the verification horizon; or a per-requester quota).

### R5-09 (low) Made-up tokens cost the authorization server a permanent audit event each

X04: 20,000 requests with distinct made-up bearer values, no credential, 32 s on four keep-alive
connections: 20,000 introspections, 20,000 `introspect_inactive` events kept for ever
(`services/authz/core.py:329`) and scanned on every verifier read of `/audit/events`; process +9.6
MiB. The honest task stayed `conformant` (0.061 -> 0.066 s). Owner: Services (cache negative
answers; rate-limit by connection), Security engineer (bound the event log).

### R5-10 (low) S2's text report does not show the check that decided its conclusion

`output/text_S2.txt`: the PROTOCOL section lists three "does not apply" checks and "(2 more
check(s) ...)"; `worker_activity_corroborated`, the one blocking check, is among the two not
shown (`render.py:164`: not-checked checks in report order, blocking or not). The scope sentence
does say "nothing shows the worker taking part". Owner: Verifier engineer (blocking not-checked
before "does not apply").

### R5-11 (low) The rulings pin the observed word, not its cause

`rulings.json` records field, expected, observed. S2 and S17 score SUPERSEDED for any cause of
`not_establishable`:

```
FAIL RU-S2-other-cause  S2, worker process stopped before verification (no A2A task can be read): ...
          verdict SUPERSEDED   (16 checks not_checked, every A2A check among them)
FAIL RU-S17-other-cause S17 + one oversized-token request by a stranger: ... verdict SUPERSEDED
          | blocking: [mcp_exchange_observed, ..., worker_activity_corroborated]
```

The scoring itself is tight: a further mismatch, a false `verified`, a `nonconformant`, an unclean
teardown each give MISMATCH (RU-score); the hash lock holds (RU-lock), although the constant lives
in the runner it locks, so one commit changes both. Owner: Engineering Lead (record the blocking
check names in a ruling and compare them).

### R5-12 (information)

- R4C01 with registration: a registered server that never ran any task, while the real worker-ts
  did the MCP work, is `conformant`. Documented ("a consistent lie ... is not detected"); the
  scope sentence's "whose identity (worker worker-ts) the requester registered" can be read as a
  verified identity. Nothing ties the URL to the principal.
- Every report whose window others filled with tokenless requests says "a client that sends a
  request without its token keeps that request out of its task's checks" (X05). Correct, but a
  reader of that task's report may take it to be about that task's worker.
- Read in source, not run: once the enforcement point has folded unattributed minute buckets
  (more than 1,440 minutes with such traffic), a task whose window starts before the oldest kept
  minute gets `not_establishable` (`http_source.py` `_unattributed`, `complete: false`).
- After a worker restart the detail says "the worker reports no A2A task for this task id", not
  that the worker may have restarted (H05).
- The squat (A47-squat): a coordinator-token holder that names a task id before the real
  delegation makes the real one `rejected / duplicate_task_id`; the report is `nonconformant`
  (the A2A task's delegation names a grant not held). Accurate, and a denial of the task.

## 3. Honest work (part 5)

Full wiring (requester registers the worker), `r5_h_honest.py`.

| Case | Result | Verifier wall time |
|---|---|---|
| H01 harness S1 | good | 0.062 s (engine 0.015 s) |
| H02 five verifications of one task | all good | 0.056 to 0.059 s |
| H03 two interleaved tasks, one worker | both good | 0.057 s, 0.058 s |
| H04 verified 30 s after the work | good | 0.091 s |
| H05 worker restarted (same port) between task and verification | `not_establishable`, `a2a_task_found_for_task_id` not_checked: "the worker reports no A2A task for this task id" | not measured |
| H06 same worker registered and observed as `localhost` | **`nonconformant`**, `a2a_agent_card_declares_expected_version` fail (R5-05) | not measured |
| H07 registered URL with a long path | `not_establishable`, `observed_server_registered_by_requester` not_checked (R5-05) | not measured |

Also good: honest S1 after 10,001 tokenless requests (R4X12), after 300 (X05), after 20,000 made-up
tokens (X04); after six coordinator-token delegations naming its id (R4B08).

## 4. The text report (part 6)

| Report | lines | above LIMITS | widest |
|---|---|---|---|
| S1, test URL | 50 | 37 | 100 |
| S1, realistic URL (77 chars) and principal (65 chars) | 55 | 42 | 100 |
| S2, test URL | 59 | 43 | 100 |
| S2, realistic URL and principal | 61 | 45 | 100 |

The 50-line budget above LIMITS holds with realistic identifiers (the principal is printed four
times in the scope of an honest report). The scope sentence is printed whole, ASCII only, no
"overall", "verdict", "score", "passed". To a non-engineer the honest scope reads correctly in its
second and fourth parts; the first ("whose identity ... the requester registered") and third
("Corroborated by records ...") over-read when the only record is a redemption (R5-02). Nothing
in the text is an overall verdict; "there is no combined result" is printed under OUTCOME.

## 5. Controls that held

- **Registration.** The observer runs only against the registered URL; no pair of different servers
  compares equal; a redirect from the registered server is not followed (0 requests reached the
  target, A10); the coordinator and the worker have no path to the registry; a second, different
  worker for a task is refused.
- **Binding checks.** Another principal's exchanges or decisions in the task: `nonconformant` (A07).
  Records of another task only: `not_establishable` (A06). Delegation part naming another task
  (R4C09), a grant not held for the task (R4C08 second task, R4C02), a failed task with a completed
  claim (R4C04), timestamps in 2036 (R4C05), a card that also lists JSONRPC 0.3 (R4C06b), work at
  the direct door (A03): all `nonconformant`.
- **Attribution.** Exchange principals come from the enforcement point's own introspection or the
  tool handler's decision; I found no way to place a principal or a task id in a record from the
  request. Corroborating records of another task are never counted.
- **Round-4 fixes.** R4-01 (10,001 tokenless requests: honest stays `conformant`), R4-03 while the
  worker runs (six coordinator-token delegations: no change), R4-04 (`initialize` and `tools/list`
  under 2025-06-18: `nonconformant`, statuses recorded), R4-07 C04/C05/C06b, R4-11 store cost
  (builder's tests) all held.
- **Rulings scoring.** Exact mismatch list, no SUPERSEDED with a false acceptance or an unclean
  teardown, hash lock enforced; S2 and S17's `not_establishable` comes from
  `worker_activity_corroborated` alone (RU-S2, RU-S17).

## 6. The builders' suites, re-run

Run by me at `e2eb83d`, output in `output/builder_suites.txt`: `verifier/tests` OK (including the
AA-045 real-stack load test: 100,000 tokenless requests and 5,000 other tasks, honest task still
`conformant`), `services/erp_mcp/tests` 85 OK, `agents/coordinator_py/tests` 52 OK, worker Node
tests 22 pass. None covers R5-01 (an introspection that fails for a non-token), R5-02 (redemption
only), R5-03 (a failure discarded by the cap) or R5-04 (rebinding after restart).

## 7. What I did not reach

- The command-line path (`python -m aa_verifier verify --expected-worker`) and `cli/client.py`:
  read, not run; R5-07 is from the in-process registry.
- Split deployment, TLS, `allow_non_loopback=True`, a proxy or `--public-url`: not tested.
- The default `max_tasks=10,000` eviction was run once and failed on my client's port exhaustion;
  the finding uses 500 and extrapolates.
- The 24-hour fold of unattributed minutes (R5-12): read in source only.
- Worker eviction after one hour (`retention_time`) and after 10,000 tasks: not waited for; R5-04
  is shown with a restart and argued for retention from source.
- Rounds 1 to 3 attacks on `verified` (quarantine, validation, grant re-read): not re-run; the
  re-checked set is round 4's C01, C02, C04, C05, C06b, C08, C09, C15 (A03), C16 (A04), B08, X02,
  X12 (12 of round 4's 27 successful attacks).
- Timing of authorization-server outages (the legitimate cause of `token_not_resolved`).

## 8. Judgment

For a scripted demonstration to a technical outside audience:

- **Outcome (`verified` / `contradicted` / ...)**: fit. Nothing this round produced a wrong
  `verified`. Say aloud: it assumes honest authorization server, enforcement point, system of
  record and verifier; it covers only the named sources; what is written after the reads began is
  not in the report.
- **Authorization (`within_authority`)**: fit, with the same assumptions, and: a delegate minting
  grants during verification can turn `contradicted` into `not_establishable` (R4-06, unchanged).
- **Protocol (`conformant`)**: fit only with these limits said aloud, and only after R5-01 is
  fixed or the demo stack is closed to strangers: the A2A facts are the registered server's own
  answers after the fact, nothing ties that server to the principal; `conformant` needs only one
  record of the registered principal (a token request is enough, R5-02), so it says nothing about
  whether MCP work was done; it can be switched to `not_establishable` by one unauthenticated
  request (R5-01), by the worker itself (R5-03), or by a restart; and it can wrongly read
  `nonconformant` for honest work after a restart plus a stray delegation (R5-04) or under another
  spelling of the worker's address (R5-05). In the script, register the worker by the exact URL it
  announces and do not restart it between work and verification.
