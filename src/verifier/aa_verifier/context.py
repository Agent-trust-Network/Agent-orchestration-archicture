"""What the caller hands the engine: observations and the task window. There is deliberately
no field for criteria, system-of-record records or pre-fetched evidence: the engine reads those
itself. Since AA-026 the same holds for grants (read from the authorization server through the
GrantSource) and since AA-034 for the decision log (read from the enforcement point through the
DecisionSource). `grants`, `decisions` and `decisions_complete` are still accepted, but only as
the caller's view: they are never used for binding, for any criterion or for the authorization
conclusion, and a difference from what the verifier read itself is stated in `limits`."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import aa_contracts as aa


@dataclass(frozen=True, kw_only=True)
class VerificationContext:
    task_id: str
    #: A2A task states, MCP exchanges, the agent's claim. Never evidence of outcome.
    observations: tuple[aa.ExecutionObservation, ...]
    #: task window: grant not_before or first decision ... when the verifier began collecting
    started_at: str
    completed_at: str
    expected_a2a_version: str | None = None
    #: NOT AUTHORITATIVE. The grants the caller believes the task has; compared, never used.
    grants: tuple[aa.DelegationGrant, ...] = ()
    #: NOT AUTHORITATIVE (AA-034). The decisions the caller believes the enforcement point
    #: logged, and whether the caller believes that list is whole; compared, never used.
    decisions: tuple[aa.PolicyDecision, ...] = ()
    decisions_complete: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.task_id, str) or not self.task_id:
            raise ValueError("task_id must be a non-empty string")
        if type(self.decisions_complete) is not bool:
            raise ValueError("decisions_complete must be a boolean")
        for name, cls in (("grants", aa.DelegationGrant), ("decisions", aa.PolicyDecision),
                          ("observations", aa.ExecutionObservation)):
            value = tuple(getattr(self, name))
            for item in value:
                if not isinstance(item, cls):
                    raise ValueError(f"{name} must contain only aa_contracts.{cls.__name__} records")
            object.__setattr__(self, name, value)
        ids = [g.grant_id for g in self.grants]
        if len(set(ids)) != len(ids):
            raise ValueError("grants contains a duplicate grant_id")
        for name in ("started_at", "completed_at"):
            try:
                aa.parse_ts(getattr(self, name))
            except aa.ContractError as exc:
                raise ValueError(f"{name}: {exc}") from None
        if self.expected_a2a_version is not None and not isinstance(self.expected_a2a_version, str):
            raise ValueError("expected_a2a_version must be a string or None")

    _KEYS = frozenset({"task_id", "grants", "decisions", "observations", "started_at", "completed_at",
                       "expected_a2a_version"})

    @classmethod
    def from_dict(cls, data: Any) -> "VerificationContext":
        """Strict parse of the CLI context file:
        {"task_id", "observations": [ExecutionObservation], "started_at", "completed_at",
         "expected_a2a_version"?,
         "grants"?: [DelegationGrant]  (the caller's view; not authoritative),
         "decisions"?: {"records": [PolicyDecision], "complete": bool}  (the caller's view; not authoritative)}
        Unknown keys are refused. Raises ValueError (ContractError is a ValueError)."""
        if not isinstance(data, dict):
            raise ValueError("context must be a JSON object")
        unknown = sorted(set(data) - cls._KEYS)
        if unknown:
            raise ValueError(f"context has unknown field(s): {', '.join(unknown)}")
        missing = sorted(cls._KEYS - {"expected_a2a_version", "grants", "decisions"} - set(data))
        if missing:
            raise ValueError(f"context is missing field(s): {', '.join(missing)}")
        dec = data.get("decisions", {"records": [], "complete": True})
        if not isinstance(dec, dict) or set(dec) != {"records", "complete"} or not isinstance(dec["records"], list):
            raise ValueError('context "decisions" must be {"records": [...], "complete": bool}')
        for name in ("grants", "observations"):
            if not isinstance(data.get(name, []), list):
                raise ValueError(f'context "{name}" must be an array')
        return cls(
            task_id=data["task_id"],
            grants=tuple(aa.DelegationGrant.from_dict(g, path=f"/grants/{i}")
                         for i, g in enumerate(data.get("grants", []))),
            decisions=tuple(aa.PolicyDecision.from_dict(d, path=f"/decisions/records/{i}")
                            for i, d in enumerate(dec["records"])),
            decisions_complete=dec["complete"],
            observations=tuple(aa.ExecutionObservation.from_dict(o, path=f"/observations/{i}")
                               for i, o in enumerate(data["observations"])),
            started_at=data["started_at"], completed_at=data["completed_at"],
            expected_a2a_version=data.get("expected_a2a_version"))
