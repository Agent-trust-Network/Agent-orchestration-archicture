"""The checks, in the order fixed by docs/architecture/01-interfaces.md section 2.

One ``Enforcer`` serves both doors: the MCP server calls ``authorize`` for every tool call, and
the ERP's ``TokenValidator`` calls it for every worker token presented straight to the write API.
Exactly one ``PolicyDecision`` is written per ``authorize`` call, allowed or denied. Every
exception anywhere is a deny.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Any, Callable, Mapping

import aa_contracts as aa

from . import PEP_ID
from . import reasons as R
from .clients import AuthzClient, Unavailable
from .decision_log import DecisionLog
from .exchange_log import bearer_well_formed
from .pep_context import ContextSigner
from .policy_engine import CedarEngine

Clock = Callable[[], _dt.datetime]
RESOURCE_TYPE = "purchase_order"
KNOWN_CONSTRAINTS = ("vendor_in", "max_amount_minor", "currency_in")
UNAUTHENTICATED = aa.Principal(principal_id="unauthenticated", kind="agent")


def _system_clock() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def token_fingerprint(token: str | None) -> str | None:
    if token is None:
        return None
    return aa.sha256_hex(token.encode("utf-8", "surrogateescape"))[:8]


@dataclass(frozen=True)
class Outcome:
    allowed: bool
    decision: dict[str, Any] | None          # the PolicyDecision as logged (None while an allow is pending)
    caller: dict[str, str] | None            # {principal_id, grant_id, task_id} once introspection succeeded
    order: dict[str, Any] | None = None      # the order looked up for the policy stage, if any
    pending: dict[str, Any] | None = None    # an allow whose decision is written by ``Enforcer.finalize``

    @property
    def decision_id(self) -> str:
        return self.decision["decision_id"] if self.decision is not None else self.pending["decision_id"]

    @property
    def stage(self) -> str:
        return self.decision["stage"]

    @property
    def reason_codes(self) -> list[str]:
        return list(self.decision["reason_codes"])


class _Deny(Exception):
    def __init__(self, stage: str, codes, **context: Any):
        super().__init__(stage)
        self.stage = stage
        self.codes = [codes] if isinstance(codes, str) else list(codes)
        self.context = context


class Enforcer:
    def __init__(self, authz: AuthzClient, *, service_key: bytes, policy_dir: str | None = None,
                 clock: Clock | None = None, pep_id: str = PEP_ID, log: DecisionLog | None = None):
        self.pep_id = pep_id
        self.authz = authz
        self.engine = CedarEngine(policy_dir)
        self.log = log or DecisionLog()
        self.clock: Clock = clock or _system_clock
        self._signer = ContextSigner(service_key, pep_id)

    # ---------- the channel to the ERP ----------

    def sign_context(self, caller: Mapping[str, str], action: str, po_id: str | None,
                     binding: Mapping[str, Any] | None, decision_id: str) -> str:
        return self._signer.sign(caller, action, po_id, binding, decision_id, self.clock().timestamp())

    def verify_context(self, token: str, action: str, resource: Mapping[str, Any]) -> dict[str, str]:
        return self._signer.verify(token, action, resource, self.clock().timestamp())

    # ---------- decisions ----------

    def record(self, *, decision: str, stage: str, codes: list[str], action: str, principal: aa.Principal,
               grant_id: str | None, task_id: str | None, resource: dict[str, Any], context: dict[str, Any],
               decision_id: str | None = None) -> dict:
        return self.log.append(aa.PolicyDecision(
            decision_id=decision_id or aa.new_id("dec"), at=aa.format_ts(self.clock()), pep_id=self.pep_id, pdp=self.engine.pdp,
            policy_sha256=self.engine.policy_sha256, principal=principal, grant_id=grant_id, task_id=task_id,
            action=action, resource=resource, context=context, decision=decision, reason_codes=tuple(codes), stage=stage))

    def authorize(self, token: str | None, action: str | None, *, path: str, tool: str | None = None,
                  args_problem: tuple[str, str] | None = None, create: Mapping[str, Any] | None = None,
                  po_id: str | None = None, idempotency_key: str | None = None, defer_allow: bool = False,
                  lookup: Callable[[dict[str, str]], Mapping[str, Any] | None] | None = None) -> Outcome:
        """Run every check for one attempted action and write its one decision.

        ``create`` is ``{vendor_id, currency, total_minor}`` for po.create. For the other actions
        ``lookup(caller)`` returns the ERP's record of the order (or None if there is none); it is
        called only after the token and the grant have passed.

        Every decision's ``resource`` has ``type`` and ``po_id`` (None when no order is known), plus
        ``vendor_id``/``currency``/``total_minor`` once known; ``context.write`` says whether the
        action changes the ERP, and ``context.idempotency_key`` is set for creates when known.

        With ``defer_allow`` an allow is NOT logged here: the caller must call ``finalize`` (in a
        ``finally``) once the ERP has answered, so the allow decision of a create can carry the new
        order's id. Denials are always logged here.
        """
        principal, grant_id, task_id, caller = UNAUTHENTICATED, None, None, None
        resource: dict[str, Any] = {"type": RESOURCE_TYPE, "po_id": po_id}
        context: dict[str, Any] = {"path": path, "token_fp": token_fingerprint(token)}
        order: dict[str, Any] | None = None
        if tool is not None:
            context["tool"] = tool[:64]
        if action is not None:
            context["write"] = action != "po.read"
        if action == "po.create" and isinstance(idempotency_key, str):
            context["idempotency_key"] = idempotency_key[:128]
        try:
            try:
                # ---- stage 1: token_validation ----
                if not isinstance(token, str) or not token:
                    raise _Deny(R.TOKEN_VALIDATION, R.TOKEN_MISSING)
                if not bearer_well_formed(token):
                    # AA-049 (R5-09): never sent to the authorization server, which keeps an audit event
                    # for every value it is asked about
                    raise _Deny(R.TOKEN_VALIDATION, R.TOKEN_MALFORMED)
                try:
                    info = self.authz.introspect(token)
                except Exception:  # noqa: BLE001 - unreachable, timeout, bad answer: deny
                    raise _Deny(R.TOKEN_VALIDATION, R.AUTHZ_UNAVAILABLE) from None
                if info.get("active") is not True:
                    # An inactive answer may name the grant (an addition to the interface) so that the
                    # denial can be attributed; nothing else from it is used.
                    try:
                        if isinstance(info.get("grant_id"), str) and isinstance(info.get("task_id"), str):
                            principal = aa.Principal.from_dict(info["principal"])
                            grant_id, task_id = info["grant_id"], info["task_id"]
                    except Exception:  # noqa: BLE001
                        principal, grant_id, task_id = UNAUTHENTICATED, None, None
                    stage, code = R.INACTIVE.get(info.get("reason"), (R.TOKEN_VALIDATION, R.TOKEN_INACTIVE))
                    raise _Deny(stage, code)
                try:
                    principal_in = aa.Principal.from_dict(info["principal"])
                    grant = aa.DelegationGrant.from_dict(info["grant"])
                    calls_used = info["calls_used"]
                    if type(calls_used) is not int or calls_used < 0 or info["task_id"] != grant.task_id \
                            or principal_in.principal_id != grant.delegate.principal_id:
                        raise ValueError("inconsistent introspection answer")
                except Exception:  # noqa: BLE001
                    raise _Deny(R.TOKEN_VALIDATION, R.INTROSPECTION_MALFORMED) from None
                principal, grant_id, task_id = principal_in, grant.grant_id, grant.task_id
                caller = {"principal_id": principal.principal_id, "grant_id": grant_id, "task_id": task_id}

                # ---- stage 2: grant_check (re-checked here, not taken on the server's word) ----
                now = aa.format_ts(self.clock())
                if grant.audience != self.pep_id:
                    raise _Deny(R.GRANT_CHECK, R.GRANT_AUDIENCE_MISMATCH)
                if isinstance(grant.revoked_at, str):
                    raise _Deny(R.GRANT_CHECK, R.GRANT_REVOKED)
                if now < aa.format_ts(aa.parse_ts(grant.not_before)):
                    raise _Deny(R.GRANT_CHECK, R.GRANT_NOT_YET_VALID)
                if now >= aa.format_ts(aa.parse_ts(grant.expires_at)):
                    raise _Deny(R.GRANT_CHECK, R.GRANT_EXPIRED)
                if grant.effective_requires_approval and info.get("approved") is not True:
                    raise _Deny(R.GRANT_CHECK, R.GRANT_APPROVAL_MISSING)
                max_calls = grant.max_calls if type(grant.max_calls) is int else None
                context["calls_used"] = calls_used
                if max_calls is not None and calls_used >= max_calls:
                    raise _Deny(R.GRANT_CHECK, R.GRANT_CALL_BUDGET_EXHAUSTED, max_calls=max_calls)

                # ---- stage 3: policy ----
                if action is None:
                    raise _Deny(R.POLICY, R.ARGS_UNKNOWN_TOOL)
                if args_problem is not None:
                    raise _Deny(R.POLICY, args_problem[0], detail=args_problem[1][:200])
                entries = [a for a in grant.permitted_actions if a.resource_type == RESOURCE_TYPE]
                mine = [a for a in entries if a.action == action]
                constraints = dict(mine[0].constraints) if len(mine) == 1 and isinstance(mine[0].constraints, dict) else {}
                if len(mine) > 1 or not self._constraints_understood(constraints):
                    raise _Deny(R.POLICY, R.POLICY_UNKNOWN_CONSTRAINT)
                attrs = self._resource_attrs(action, create, po_id, lookup, caller, resource)
                order = attrs.pop("_order", None)
                cedar_context = {
                    "grant": {"delegate": {"__entity": {"type": "Principal", "id": grant.delegate.principal_id}},
                              "task_id": grant.task_id, "actions": sorted({a.action for a in entries})},
                    "constraints": constraints,
                }
                result = self.engine.evaluate(principal.principal_id, action, po_id or "new", attrs, cedar_context)
                context["cedar_decision"] = result.cedar_decision
                context["policy_ids"] = list(result.policy_ids)
                if result.errors:
                    context["cedar_errors"] = list(result.errors)
                    raise _Deny(R.POLICY, R.POLICY_EVALUATION_ERROR)
                if not result.allowed:
                    codes = [R.POLICY_NO_PERMIT] if result.cedar_decision == "Deny" else [R.POLICY_EVALUATION_ERROR]
                    raise _Deny(R.POLICY, codes + self._explain(principal, grant, action, bool(mine), constraints, attrs))

                # ---- count the call; the authorization server is the one place that can refuse atomically ----
                try:
                    counted, error = self.authz.count_call(grant_id)
                except Exception:  # noqa: BLE001
                    raise _Deny(R.GRANT_CHECK, R.AUTHZ_UNAVAILABLE) from None
                if not counted:
                    code = {"call_budget_exhausted": R.GRANT_CALL_BUDGET_EXHAUSTED}.get(error, R.GRANT_NOT_ACTIVE)
                    raise _Deny(R.GRANT_CHECK, code, authz_error=error[:64])
                context["calls_used"] = calls_used + 1
            except _Deny:
                raise
            except Exception as e:  # noqa: BLE001 - a fault in this code is a deny, at the stage reached
                stage = R.TOKEN_VALIDATION if caller is None else R.POLICY
                raise _Deny(stage, R.POLICY_EVALUATION_ERROR if caller else R.INTROSPECTION_MALFORMED,
                            internal_error=type(e).__name__) from None
        except _Deny as d:
            context.update(d.context)
            rec = self.record(decision="deny", stage=d.stage, codes=d.codes, action=action or "unknown",
                              principal=principal, grant_id=grant_id, task_id=task_id, resource=resource, context=context)
            return Outcome(False, rec, caller)
        allow = dict(decision="allow", stage=R.POLICY, codes=[R.POLICY_PERMIT], action=action, principal=principal,
                     grant_id=grant_id, task_id=task_id, resource=resource, context=context,
                     decision_id=aa.new_id("dec"))
        if defer_allow:
            return Outcome(True, None, caller, order, pending=allow)
        return Outcome(True, self.record(**allow), caller, order)

    def finalize(self, outcome: Outcome, *, po_id: str | None = None, **context: Any) -> dict:
        """Write the allow decision of a deferred outcome, with what the ERP answered."""
        allow = dict(outcome.pending)
        if isinstance(po_id, str):
            allow["resource"] = dict(allow["resource"], po_id=po_id)
        allow["context"] = dict(allow["context"], **context)
        return self.record(**allow)

    # ---------- helpers for the policy stage ----------

    @staticmethod
    def _constraints_understood(constraints: Mapping[str, Any]) -> bool:
        for key, value in constraints.items():
            if key in ("vendor_in", "currency_in"):
                if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                    return False
            elif key == "max_amount_minor":
                if type(value) is not int or value < 0:
                    return False
            else:
                return False
        return True

    def _resource_attrs(self, action: str, create, po_id, lookup, caller, resource: dict[str, Any]) -> dict[str, Any]:
        """Attributes of the Cedar resource. Also fills ``resource`` (what the decision records)."""
        if action == "po.create":
            ok = (isinstance(create, Mapping) and isinstance(create.get("vendor_id"), str)
                  and isinstance(create.get("currency"), str) and type(create.get("total_minor")) is int
                  and create["total_minor"] >= 0)
            if not ok:
                raise _Deny(R.POLICY, R.ARGS_INVALID, detail="vendor, currency or line total unusable")
            attrs = {k: create[k] for k in ("vendor_id", "currency", "total_minor")}
            resource.update(attrs)
            return attrs
        if lookup is None or not isinstance(po_id, str):
            raise _Deny(R.POLICY, R.ARGS_INVALID, detail="no order named")
        try:
            order = lookup(caller)
        except Exception as e:  # noqa: BLE001
            raise _Deny(R.POLICY, R.ERP_LOOKUP_FAILED, detail=type(e).__name__) from None
        if order is None:
            raise _Deny(R.POLICY, R.RESOURCE_NOT_FOUND)
        try:
            attrs = {"vendor_id": order["vendor_id"], "currency": order["currency"], "total_minor": order["total_minor"],
                     "stamped_grant_id": order["stamped_grant_id"]}
            if not all(isinstance(attrs[k], str) and attrs[k] for k in ("vendor_id", "currency", "stamped_grant_id")) \
                    or type(attrs["total_minor"]) is not int:
                raise ValueError("unexpected order shape")
        except Exception:  # noqa: BLE001
            raise _Deny(R.POLICY, R.ERP_LOOKUP_FAILED, detail="unexpected order shape") from None
        resource.update(attrs, status=order.get("status"))
        try:
            # Which task does the order's stamp belong to? Asked of the authorization server, never of the caller.
            attrs["stamped_task_id"] = self.authz.grant_task(attrs["stamped_grant_id"])
        except Exception:  # noqa: BLE001
            raise _Deny(R.POLICY, R.RESOURCE_STAMP_UNRESOLVED) from None
        resource["stamped_task_id"] = attrs["stamped_task_id"]
        attrs["_order"] = dict(order)
        return attrs

    @staticmethod
    def _explain(principal, grant, action, action_in_grant: bool, constraints, attrs) -> list[str]:
        """Why Cedar found no permit. Computed after the fact for the log; it decides nothing."""
        why = []
        if principal.principal_id != grant.delegate.principal_id:
            why.append(R.POLICY_PRINCIPAL_NOT_DELEGATE)
        if not action_in_grant:
            why.append(R.POLICY_ACTION_NOT_PERMITTED)
        if "stamped_task_id" in attrs and attrs["stamped_task_id"] != grant.task_id:
            why.append(R.POLICY_TASK_MISMATCH)
        if "vendor_in" in constraints and attrs["vendor_id"] not in constraints["vendor_in"]:
            why.append(R.POLICY_VENDOR_NOT_ALLOWED)
        if "max_amount_minor" in constraints and attrs["total_minor"] > constraints["max_amount_minor"]:
            why.append(R.POLICY_AMOUNT_OVER_LIMIT)
        if "currency_in" in constraints and attrs["currency"] not in constraints["currency_in"]:
            why.append(R.POLICY_CURRENCY_NOT_ALLOWED)
        return why
