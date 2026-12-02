# policy

Cedar policies for the simulated ERP's purchase-order actions (ticket AA-008, ADR-006, ADR-010).

- `erp.cedar` is the whole policy set. The enforcement point (`services/erp_mcp/`) reads every `*.cedar` file in this directory in name order, joins them, parses the result **once** at start-up, and records the SHA-256 of that exact text as `policy_sha256` in every `PolicyDecision`.
- Engine: Cedar through `cedarpy` 4.12.2 (bundled engine 4.12.0), called through one function, `CedarEngine.evaluate`, so OPA can replace it.

## The three mandatory conditions (ADR-010)

1. **Static text.** Policy text is these files. It is never assembled from request data, grant fields, tool arguments or agent output. Those values go only into the request's entities and context. The loader takes a directory path chosen at start-up, never a string from a caller.
2. **Any evaluation error is a deny.** If Cedar reports any error, or the call raises, or the decision is anything other than `Allow`, the enforcement point denies with `policy.evaluation_error`, even if another permit matched.
3. **Permit-only over default deny.** There is no `forbid`. A policy that errors is skipped by Cedar, so a `forbid` that errors would silently stop forbidding.

## What the policies check

| Action | Conditions (all must hold) |
|---|---|
| every action | the principal is the grant's delegate; the action is in the grant's permitted actions; if the grant constrains this action: vendor in `vendor_in`, total at most `max_amount_minor`, currency in `currency_in` |
| `po.create` | the vendor, currency and total come from the tool arguments; the total is computed by the enforcement point as the sum of `qty * unit_minor`, integers only |
| `po.submit`, `po.cancel`, `po.read` | the order's `stamped_grant_id` belongs to the same task as the calling grant (`resource.stamped_task_id == context.grant.task_id`). The enforcement point reads the stamp from the ERP and asks the authorization server which task that grant belongs to |

## What is decided before Cedar is asked

Token validity, audience, validity window, revocation, approval and the call budget are checked by the enforcement point from the authorization server's introspection answer (stages `token_validation` and `grant_check`). A grant whose constraints for the action contain a key other than `vendor_in`, `max_amount_minor`, `currency_in` is denied before evaluation (`policy.unknown_constraint`): a constraint that is not understood is never ignored.

## Limits

- No Cedar schema is used; a wrongly typed attribute surfaces as an evaluation error, which is a deny.
- `policy0`, `policy1`, ... in a decision's `context.policy_ids` are the engine's positional ids in file order; the `@id` annotations are for readers.
- The engine is inside advisory GHSA-m84h-6f26-p3p7 (policy parser). Condition 1 is what keeps it unreachable. Revisit before anything leaves loopback.
