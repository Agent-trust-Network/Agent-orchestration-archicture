"""Narrowing check for child grants: every dimension must be narrower than or equal to the parent.

Pure functions over plain dicts (the JSON form of a DelegationGrant). ``check_narrowing`` returns
``None`` when the child is acceptable, otherwise ``(dimension, detail)``. Anything that cannot be
shown to restrict is refused.
"""
from __future__ import annotations

from typing import Any, Mapping

# Constraint keys whose meaning is known. Each can only restrict what an action may do, so a child
# may add one that its parent lacks. Any other key is opaque: it must be carried over unchanged.
KNOWN_CONSTRAINTS = ("vendor_in", "max_amount_minor", "currency_in")
_SET_KEYS = ("vendor_in", "currency_in")

DIMENSIONS = ("delegate_chain", "parent_state", "task_id", "audience", "actions", "constraints", "max_calls",
              "expiry", "requires_approval")


def _is_int(v: Any) -> bool:
    return type(v) is int


def constraint_problem(key: str, value: Any) -> str | None:
    """Type check for a known constraint value. Unknown keys are not judged here."""
    if key in _SET_KEYS:
        if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
            return "%s must be a list of non-empty strings" % key
    elif key == "max_amount_minor":
        if not _is_int(value) or value < 0:
            return "max_amount_minor must be a non-negative integer of minor units"
    return None


def _constraints_narrower(action: str, parent: Mapping[str, Any], child: Mapping[str, Any]) -> str | None:
    for key, pval in parent.items():
        if key not in child:
            return "%s: child drops the parent's constraint %r" % (action, key)
        cval = child[key]
        if key in _SET_KEYS:
            extra = sorted(set(cval) - set(pval))
            if extra:
                return "%s: %s adds %s" % (action, key, extra)
        elif key == "max_amount_minor":
            if cval > pval:
                return "%s: max_amount_minor %d exceeds the parent's %d" % (action, cval, pval)
        elif cval != pval or type(cval) is not type(pval):
            return "%s: constraint %r is not understood here and differs from the parent's" % (action, key)
    for key in child:
        if key not in parent and key not in KNOWN_CONSTRAINTS:
            return "%s: constraint %r is not understood here; cannot show that it restricts" % (action, key)
    return None


def check_narrowing(parent: Mapping[str, Any], child: Mapping[str, Any]) -> tuple[str, str] | None:
    """``parent`` and ``child`` are grant dicts. The child's ``expires_at`` and the parent's are
    fixed-width UTC strings from ``aa_contracts.format_ts`` and so compare lexically."""
    if child["task_id"] != parent["task_id"]:
        return "task_id", "a child grant must be for the parent's task"
    if child["audience"] != parent["audience"]:
        return "audience", "a child grant must keep the parent's audience"
    parent_actions = {(a["action"], a["resource_type"]): a for a in parent["permitted_actions"]}
    for entry in child["permitted_actions"]:
        key = (entry["action"], entry["resource_type"])
        if key not in parent_actions:
            return "actions", "%s on %s is not permitted by the parent" % key
    for entry in child["permitted_actions"]:
        p = parent_actions[(entry["action"], entry["resource_type"])]
        problem = _constraints_narrower(entry["action"], p.get("constraints") or {}, entry.get("constraints") or {})
        if problem:
            return "constraints", problem
    if "max_calls" in parent:
        if "max_calls" not in child:
            return "max_calls", "the parent limits calls to %d; the child must set a limit" % parent["max_calls"]
        if child["max_calls"] > parent["max_calls"]:
            return "max_calls", "%d exceeds the parent's %d" % (child["max_calls"], parent["max_calls"])
    if child["expires_at"] > parent["expires_at"]:
        return "expiry", "%s is later than the parent's %s" % (child["expires_at"], parent["expires_at"])
    if parent.get("requires_approval") and not child.get("requires_approval"):
        return "requires_approval", "the parent requires approval; the child cannot drop it"
    return None
