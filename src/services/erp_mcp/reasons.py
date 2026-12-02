"""The stable reason codes written to ``PolicyDecision.reason_codes``. One list, one place.

A code is ``<area>.<what>``. Codes are never renamed; new ones are added here and in README.md.
Each denial carries the code of the check that failed first; a Cedar denial additionally carries
explanatory ``policy.*`` codes computed by the enforcement point after Cedar has answered (they
explain the denial, they do not make it).
"""
from __future__ import annotations

TOKEN_VALIDATION = "token_validation"
GRANT_CHECK = "grant_check"
POLICY = "policy"

# ----- stage token_validation -----
TOKEN_MISSING = "token.missing"                    # no bearer token on the request
TOKEN_UNKNOWN = "token.unknown"                    # the authorization server does not know the token
TOKEN_MALFORMED = "token.malformed"                # AA-049: not a token (over 512 characters or outside RFC 6750 b64token); not introspected
TOKEN_EXPIRED = "token.expired"                    # the token's own lifetime is over (the grant may still be valid)
TOKEN_INACTIVE = "token.inactive"                  # inactive for a reason this component has no code for
AUTHZ_UNAVAILABLE = "authz.unavailable"            # introspection or call counting unreachable or failed
INTROSPECTION_MALFORMED = "introspection.malformed"  # the introspection answer did not have the agreed shape
PEP_CONTEXT_INVALID = "pep_context.invalid"        # ERP path: a token claiming to be the enforcement point's own channel was refused
PEP_CONTEXT_REPLAYED = "pep_context.replayed"      # ... because it had been used before (always with pep_context.invalid)

# ----- stage grant_check -----
GRANT_AUDIENCE_MISMATCH = "grant.audience_mismatch"  # token or grant is for another audience
GRANT_REVOKED = "grant.revoked"                    # the grant or one of its ancestors is revoked
GRANT_EXPIRED = "grant.expired"                    # past expires_at
GRANT_NOT_YET_VALID = "grant.not_yet_valid"        # before not_before
GRANT_NOT_ACTIVE = "grant.not_active"              # the grant stopped being usable between introspection and counting
GRANT_APPROVAL_MISSING = "grant.approval_missing"  # requires_approval and no approval recorded
GRANT_CALL_BUDGET_EXHAUSTED = "grant.call_budget_exhausted"  # max_calls reached (own or an ancestor's)

# ----- stage policy -----
ARGS_UNKNOWN_TOOL = "args.unknown_tool"            # tool name is not one of the four
ARGS_INVALID = "args.invalid"                      # malformed arguments: wrong type, float, negative, missing, unknown field
ARGS_STAMP_FIELD_FORBIDDEN = "args.stamp_field_forbidden"  # arguments name a stamp, grant, task or principal
ERP_LOOKUP_FAILED = "erp.lookup_failed"            # the order could not be read from the ERP
RESOURCE_NOT_FOUND = "resource.not_found"          # no such order
RESOURCE_STAMP_UNRESOLVED = "resource.stamp_unresolved"  # the order's stamped grant could not be tied to a task
POLICY_UNKNOWN_CONSTRAINT = "policy.unknown_constraint"  # the grant constrains the action with something not understood here
POLICY_EVALUATION_ERROR = "policy.evaluation_error"  # Cedar reported an error or did not answer Allow/Deny cleanly
POLICY_NO_PERMIT = "policy.no_permit"              # Cedar: no permit policy matched (default deny)
POLICY_PRINCIPAL_NOT_DELEGATE = "policy.principal_not_delegate"  # explanation
POLICY_ACTION_NOT_PERMITTED = "policy.action_not_permitted"      # explanation
POLICY_VENDOR_NOT_ALLOWED = "policy.vendor_not_allowed"          # explanation
POLICY_AMOUNT_OVER_LIMIT = "policy.amount_over_limit"            # explanation
POLICY_CURRENCY_NOT_ALLOWED = "policy.currency_not_allowed"      # explanation
POLICY_TASK_MISMATCH = "policy.task_mismatch"      # explanation: the order was stamped by another task's grant

# ----- allow -----
POLICY_PERMIT = "policy.permit"                    # every stage passed, Cedar answered Allow, the call was counted

ALL = tuple(sorted(v for k, v in globals().items() if k.isupper() and isinstance(v, str) and "." in v))

# How an inactive introspection answer maps to a stage and a code.
INACTIVE = {
    "unknown_token": (TOKEN_VALIDATION, TOKEN_UNKNOWN),
    "token_expired": (TOKEN_VALIDATION, TOKEN_EXPIRED),
    "wrong_audience": (GRANT_CHECK, GRANT_AUDIENCE_MISMATCH),
    "revoked": (GRANT_CHECK, GRANT_REVOKED),
    "grant_expired": (GRANT_CHECK, GRANT_EXPIRED),
    "not_yet_valid": (GRANT_CHECK, GRANT_NOT_YET_VALID),
}
