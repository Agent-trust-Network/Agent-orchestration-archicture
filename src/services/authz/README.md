# Simulated authorization server (AA-008)

A **labelled simulator** (ADR-007), not an identity provider. It has the shape of OAuth token exchange with authorization details: grants, narrowing, redemption, expiry, revocation, introspection. HTTP API as in `docs/architecture/01-interfaces.md` section 1. Python standard library plus `aa_contracts`. Loopback only, state in memory behind one lock.

## Run

```sh
AUTHZ_CLIENTS_FILE=clients.json .venv/bin/python -m services.authz [--port 0]
# clients.json: {"requester-1": {"kind": "human", "secret": "..."}, "worker-ts": {"kind": "agent", "secret": "..."}, ...}
```

In process: `AuthzServer(principals, clock=ManualClock()).start()` / `.stop()`; `.url`, `.events()`. The clock is injectable. Tests:

```sh
.venv/bin/python -m unittest discover -s services/authz/tests -t .
```

## What is enforced here

| Rule | Where |
|---|---|
| Every call needs HTTP Basic with a registered client secret (constant-time compare). The client id is the principal id | `server.py`, `core.authenticate` |
| A root grant (no parent) can be minted only by a principal of kind human; a task belongs to the requester who minted its first root grant | `core.mint_grant` |
| A child grant can be minted only by the parent grant's delegate, only while the parent (and its ancestors) is neither revoked nor expired | `core.mint_grant` |
| A child is narrower or equal on **every** dimension, each checked separately: same task; same audience; actions a subset (by action and resource type); per action every parent constraint kept and not widened (`vendor_in`, `currency_in` subset; `max_amount_minor` less or equal); `max_calls` set and less or equal when the parent has one; expiry not later; `requires_approval` not dropped. Refusal: `403 {error:"not_narrower", detail:"<dimension>: ..."}` | `narrowing.py` |
| Constraint keys this server does not understand: allowed in a child only when the parent has the same key with an equal value. A new unknown key is refused, because it cannot be shown to restrict. The three known keys can only restrict, so a child may add them | `narrowing.py` |
| Only the grant's delegate can redeem it, only for the grant's audience, only while it is active | `core.redeem` |
| A grant has at most one live token at a time (`409 token_already_live`). **Re-redemption after the token expires is allowed while the grant is valid**, and every redemption is logged with its ordinal. Token lifetime is at most 300 s and never beyond the grant | `core.redeem` |
| Introspection answers only the token's audience; anyone else gets `{active:false, reason:"wrong_audience"}` and nothing more | `core.introspect` |
| Revocation by the grant's delegator or the task's requester; it cascades to every descendant grant, and their tokens become inactive at once | `core.revoke` |
| Approval only by a principal of kind human. A grant counts as approved when it and every ancestor that requires approval has one | `core.approve`, `core._approved` |
| Call counting only by the grant's audience; atomic; refused past `max_calls` of the grant **or of any ancestor** (children share the parent's budget); refused on an inactive grant | `core.count_call` |
| Audit endpoints only with the verifier's credential | `core._require_verifier` |
| Tokens are `secrets.token_urlsafe(32)`; only their SHA-256 is stored; the audit list and every log line carry at most the first 8 hex characters. Client secrets are never written anywhere | `core.py` |

The append-only audit list records `grant_issued`, `grant_refused`, `token_issued`, `token_refused`, `grant_revoked`, `revoke_refused`, `grant_approved`, `approve_refused`, `call_counted`, `call_refused`, `introspect_inactive`.

## Differences from `01-interfaces.md` section 1 (all additions; nothing specified was changed)

1. `POST /introspect`, active answer: extra field `approved` (boolean). The enforcement point is required to check approval and the specified answer gave it no way to.
2. `POST /introspect`, inactive answer to the right audience for a known token: extra fields `grant_id`, `task_id`, `principal`, so the denial can be attributed to a task in the decision log. Never sent to a non-audience caller.
3. `GET /grants/{id}` for the grant's audience only: `{grant_id, task_id}`. Needed to decide whether an order's stamp belongs to the caller's task.
4. `GET /audit/events?task_id=` (verifier only): the append-only audit list, same envelope as `/audit/grants`.
5. Error codes other than `not_narrower` are this implementation's choice: `invalid_request` 400, `invalid_client` 401, `not_requester`, `not_delegate`, `wrong_audience`, `grant_revoked`, `grant_expired`, `not_authorized`, `not_human`, `not_audience` 403, `unknown_grant` 404, `token_already_live`, `call_budget_exhausted`, `grant_not_active`, `approval_not_required` 409.
6. The baseline's component table says "signed JWTs"; the interface says opaque tokens. Tokens here are opaque.
7. "A principal of kind human" may approve, as written: any human principal, not only the task's requester.

## What is simulated, and what is not covered

- Identities are a fixed table of client secrets given at start. No registration, rotation, federation, consent or user login.
- **Bearer tokens are not sender-constrained.** Whoever holds a token can use it until it expires or the grant is revoked. No DPoP or mTLS.
- **State is in memory.** A restart forgets every grant, token, approval, call count and audit entry. Nothing is signed.
- **This server is trusted**, as is the enforcement point that asks it. A compromised authorization server is out of scope in M1.
- Whether a grant was wise is not judged. A root grant is limited only by who may mint it.
- Plain HTTP on loopback, HTTP/1.0, one request per connection. Not security reviewed.
