# Simulated ERP system of record (AA-007)

A deterministic, SQLite-backed purchase-order system for the Agent Assurance prototype. It is a **simulator written by us**, not a real ERP. It gives the enforcement point a place to write and gives the verifier a separate, read-only door to check what was written.

Python 3.13 standard library only. Loopback only. No imports from `contracts/`.

## Run

From the repository root:

```sh
SOR_ERP_AUDIT_TOKEN=<secret> python3 -m services.sor_erp [--tokens-file tokens.json] [--db erp.sqlite] \
    [--write-port 0] [--audit-port 0] [--validator module:factory] [--fault-seed 0]
```

It prints one JSON line (`write_port`, `audit_port`, `admin_port`, `db_path`, `pid`) and serves until SIGTERM or SIGINT. Secrets are read from the environment and are never printed. Without `--tokens-file` or `--validator`, every write-API request is refused. The fault admin listener is off unless `--admin-port` is given, and then `SOR_ERP_ADMIN_TOKEN` is required.

In process:

```python
from services.sor_erp import ErpServer, StaticTokenValidator
with ErpServer(StaticTokenValidator(tokens), audit_token="...") as erp:
    erp.write_port, erp.audit_port
    erp.set_faults(audit_truncate_to=1); erp.reset_faults()
```

Tests:

```sh
python3 -m unittest discover -s services/sor_erp/tests -t .
```

## Write API (listener 1, `Authorization: Bearer <grant-bound token>`)

| Method and path | Action passed to the validator | Result |
|---|---|---|
| `POST /purchase-orders` | `po.create` | 201 new order; 200 with `idempotent_replay: true` if the key was already used under this grant; 409 if the key is reused with a different request |
| `POST /purchase-orders/{id}/submit` | `po.submit` | draft to submitted; 409 otherwise |
| `POST /purchase-orders/{id}/cancel` | `po.cancel` | draft or submitted to cancelled; 409 otherwise |
| `GET /purchase-orders/{id}` | `po.read` | the order |

Create body: `vendor_id`, `currency` (three capitals), `idempotency_key`, `lines` (`sku`, `qty`, `unit_price_minor`), optional `total_minor` (must equal the line total). Money is integer minor units; any float anywhere in the body is refused.

Text rules (AA-041, review R3-03; `textrules.py`, one definition used by this API and by the enforcement point's argument validation in `services/erp_mcp/args.py`). JSON can spell strings that are stored without complaint and that a reader cannot process: `"\ud800"` is valid JSON, is not encodable as UTF-8, and one such `sku` made the verifier's reads for that vendor unusable. So:

| Applies to | Rule | Refusal |
|---|---|---|
| every string in a write body, key or value, at any depth | well-formed Unicode: no surrogate code point (U+D800 to U+DFFF); no control character: C0 (U+0000 to U+001F), DEL (U+007F), C1 (U+0080 to U+009F); at most 256 characters; nesting at most 8 levels | 400 `invalid_text` |
| `vendor_id` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` (1 to 64, starts with a letter or digit) | 400 `invalid_field` |
| `sku` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | 400 `invalid_field` |
| `idempotency_key` | `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}` (1 to 128) | 400 `invalid_field` |
| `currency` | `[A-Z]{3}` | 400 `invalid_field` |
| `po_id` (in the path) | `[A-Za-z0-9-]{1,64}` | 404 |

All patterns are matched against the whole string (`fullmatch`; before AA-041 `USD\n` passed as a currency). No field of the write API is free text, so nothing outside printable ASCII is stored. A refusal under these rules creates no record and is written to `denials` with reason `invalid_input` (as a stamp injection is written with `stamp_injection`); the answer names the rule, never the value. In addition the validator is shown such a create without vendor, currency and total, so an enforcement point behind this API (`services/erp_mcp/validator.py`) refuses it itself: 403, a deny decision `args.invalid` in its log, and `args.invalid` in `denials`. Records written before AA-041 are not rewritten; the verifier tolerates them (see `verifier/README.md`, "Unreadable records").

Every request is checked through `TokenValidator.validate(token, action, resource) -> CallerContext` (`auth.py`). Record stamps (`stamped_grant_id`, `stamped_task_id`, `stamped_principal`) come only from that returned context. A body with any key naming a stamp, grant, task or principal is refused with 400; headers and query strings are ignored or refused. Refusals are written to `denials` with the first 8 hex characters of the token's SHA-256, never the token. A validator that raises or returns anything other than a `CallerContext` is treated as a refusal (503).

## Audit API (listener 2, its own static bearer token, GET only)

| Path | Filters |
|---|---|
| `GET /audit/purchase-orders` | `stamped_grant_id`, `vendor_id`, `status`, `updated_after`, `po_id` |
| `GET /audit/change-log` | `po_id`, `stamped_grant_id` |
| `GET /audit/denials` | none |

All take `limit` (1 to 500, default 100) and `cursor`. Response: `{"records", "complete", "next_cursor", "as_of", "snapshot_version"}`. `complete` is false whenever more pages remain or a truncation fault cut the result. `snapshot_version` is the highest change-log sequence number visible to that read. Unknown or repeated parameters get 400; a filter is never silently ignored. The listener reads through `mode=ro` SQLite connections and answers 405 to every other method.

## Fault switches

Set with `ErpServer.set_faults(...)` or, if enabled, `POST /admin/faults` on the admin port (`GET /admin/faults`, `POST /admin/faults/reset`).

| Switch | Effect |
|---|---|
| `slow_ms` | Delays every authenticated request on both listeners |
| `fail_next_n`, `error_rate` | Writes (POST) fail with 503 before any change; `error_rate` is seeded and repeatable |
| `audit_truncate_to` | Returns at most n records; honest: `complete: false`, no cursor |
| `audit_lie_complete` | **Dishonest-source fault for adversarial tests**: returns at most n records and claims `complete: true` |
| `audit_stale_snapshot` | `true` pins the current version, an integer pins that version; reads show the old state with the old `as_of` and `snapshot_version` |
| `audit_unavailable` | 503 |
| `audit_malformed` | 200 with the wrong shape |

## What is simulated

Vendors (five, seeded), purchase orders, a three-state lifecycle, and the token check (`StaticTokenValidator` is a fixed table; the real validator arrives in AA-008). There is no pricing, tax, approval, inventory or currency conversion.

## Known limits

- The order keeps the stamp of the grant that created it. A submit or cancel by another caller is stamped on the change-log entry only. Whether another grant may do that is the validator's decision; the ERP does not restrict it.
- The validator sees unvalidated request attributes (`vendor_id`, `total_minor`) for policy use. It must not trust them beyond that.
- Refused audit requests are not logged, because the audit listener cannot write. Body-validation errors (other than stamp injection) are not logged as denials.
- Each audit page is its own read. Pages fetched across a write can differ in `snapshot_version`; a reader that needs one consistent view must compare them.
- Under `audit_stale_snapshot`, denials are cut off by timestamp rather than by version.
- The idempotency key is required on create and is scoped to the grant.
- Append-only is enforced by SQLite triggers, which anyone holding the database file can drop. The file is not protected from other local processes.
- One writer connection behind one lock: correct, not fast. HTTP/1.0, one request per connection, no TLS.
- Not security reviewed.
