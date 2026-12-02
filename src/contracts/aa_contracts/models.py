"""Frozen dataclasses mirroring contracts/assurance-contracts.schema.json (v0.1).

Conventions
- `Cls.from_dict(d)` is strict: unknown fields, missing required fields, wrong types, wrong enum
  values and non-RFC-3339-UTC timestamps raise `ContractError` with a JSON Pointer path.
- `obj.to_dict()` returns plain JSON types and round-trips losslessly.
- An optional field that was absent holds `UNSET` and is not emitted. `None` always means an
  explicit JSON null (only accepted where the schema allows null).
- Schema `default`s are not materialised (that would break round-trip); see the `effective_*`
  properties.
- Timestamps are kept as the original strings (validated); use `parse_ts` to get a datetime.
- Typed arrays become tuples. Free-form objects (`parameters`, `constraints`, `resource`,
  `context`, `data`, `query`, `records[]`, `match`) are deep-copied plain dicts.
- Constructing a record directly (`Principal(principal_id=..., kind=...)`) runs the same checks.

Each field's converter lives in its dataclass field metadata, so there is one definition per
field. The schema validator in schema.py is separate; tests hold the two together.
"""
from __future__ import annotations

import dataclasses
import enum
from dataclasses import dataclass
from typing import Any, Callable, ClassVar, Union

from . import enums as E
from .errors import ContractError, join, type_name
from .util import ensure_json, parse_ts, to_jsonable


class Unset:
    """Type of `UNSET`: the value of an optional field that was absent."""
    _instance: ClassVar["Unset | None"] = None
    __slots__ = ()

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "UNSET"

    def __bool__(self) -> bool:
        return False

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self

    def __reduce__(self):
        return (Unset, ())


UNSET = Unset()

# --------------------------------------------------------------------------- converters
# A converter takes (value, path) and returns the stored value or raises ContractError.

Conv = Callable[[Any, str], Any]


def _fail(path: str, expected: str, value: Any):
    raise ContractError(path, f"expected {expected}, got {type_name(value)}")


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _str(v: Any, path: str) -> str:
    if not isinstance(v, str):
        _fail(path, "string", v)
    return ensure_json(v, path)


def _bool(v: Any, path: str) -> bool:
    if not isinstance(v, bool):
        _fail(path, "boolean", v)
    return v


def _num(v: Any, path: str) -> int | float:
    if not _is_number(v):
        _fail(path, "number", v)
    return ensure_json(v, path)


def _int(minimum: int | None = None) -> Conv:
    def conv(v: Any, path: str) -> int:
        if not _is_number(v) or (isinstance(v, float) and not (ensure_json(v, path) == v and v.is_integer())):
            _fail(path, "integer", v)
        v = int(v)  # integral floats (the protobuf quirk) are stored as int
        if minimum is not None and v < minimum:
            raise ContractError(path, f"{v} is below the minimum {minimum}")
        return v
    return conv


def _ts(v: Any, path: str) -> str:
    parse_ts(v, path)
    return str(v)


def _obj(v: Any, path: str) -> dict:
    if not isinstance(v, dict):
        _fail(path, "object", v)
    return ensure_json(v, path)


def _any(v: Any, path: str) -> Any:
    return ensure_json(v, path)


def _scalar(*, string=False, number=False, boolean=False, null=False) -> Conv:
    names = [n for n, on in (("string", string), ("number", number), ("boolean", boolean), ("null", null)) if on]

    def conv(v: Any, path: str) -> Any:
        ok = ((null and v is None) or (boolean and isinstance(v, bool)) or (string and isinstance(v, str))
              or (number and _is_number(v)))
        if not ok:
            _fail(path, " or ".join(names), v)
        return ensure_json(v, path)
    return conv


def _enum(cls: type[enum.StrEnum]) -> Conv:
    def conv(v: Any, path: str) -> enum.StrEnum:
        if not isinstance(v, str):
            _fail(path, "string", v)
        try:
            return cls(str(v))
        except ValueError:
            raise ContractError(path, f"{str(v)!r} is not one of {[m.value for m in cls]!r}") from None
    conv.enum = cls
    return conv


def _nullable(inner: Conv) -> Conv:
    def conv(v: Any, path: str) -> Any:
        return None if v is None else inner(v, path)
    return conv


def _list(item: Conv, min_items: int = 0) -> Conv:
    def conv(v: Any, path: str) -> tuple:
        if not isinstance(v, list):
            _fail(path, "array", v)
        if len(v) < min_items:
            raise ContractError(path, f"needs at least {min_items} item(s), got {len(v)}")
        return tuple(item(x, join(path, i)) for i, x in enumerate(v))
    return conv


def _map(value: Conv) -> Conv:
    def conv(v: Any, path: str) -> dict:
        if not isinstance(v, dict):
            _fail(path, "object", v)
        ensure_json(v, path)
        return {k: value(x, join(path, k)) for k, x in v.items()}
    return conv


def _rec(cls: type["Record"]) -> Conv:
    def conv(v: Any, path: str) -> "Record":
        return cls.from_dict(v, path=path)
    return conv


def _req(conv: Conv) -> Any:
    return dataclasses.field(metadata={"conv": conv})


def _opt(conv: Conv) -> Any:
    return dataclasses.field(default=UNSET, metadata={"conv": conv})


# --------------------------------------------------------------------------- base

class Record:
    """Base of every contract dataclass."""
    __aa_record__: ClassVar[bool] = True

    @classmethod
    def _parse(cls, data: Any, path: str) -> dict[str, Any]:
        if not isinstance(data, dict):
            _fail(path, "object", data)
        fields = {f.name: f for f in dataclasses.fields(cls)}
        for key in data:
            if not isinstance(key, str):
                raise ContractError(path, f"object key must be a string, got {type_name(key)}")
        for key in sorted(data):
            if key not in fields:
                raise ContractError(join(path, key), f"unknown field (not in {cls.__name__})")
        out: dict[str, Any] = {}
        for name, f in fields.items():
            if name in data:
                out[name] = f.metadata["conv"](data[name], join(path, name))
            elif f.default is dataclasses.MISSING:
                raise ContractError(join(path, name), f"missing required field of {cls.__name__}")
        cls._cross_field(out, path)
        return out

    @classmethod
    def _cross_field(cls, values: dict[str, Any], path: str) -> None:
        """Hook for rules that span fields. `values` holds only the fields that were present."""

    @classmethod
    def from_dict(cls, data: Any, *, path: str = ""):
        """Strictly build a record from plain JSON data. Raises ContractError."""
        return cls(**cls._parse(data, path))

    def __post_init__(self) -> None:
        # Validate and normalise whatever the constructor was given (also covers direct
        # construction and dataclasses.replace), so an instance is always a valid record.
        raw = {f.name: to_jsonable(getattr(self, f.name)) for f in dataclasses.fields(self)
               if getattr(self, f.name) is not UNSET}
        for name, value in type(self)._parse(raw, "").items():
            object.__setattr__(self, name, value)

    def to_dict(self) -> dict[str, Any]:
        """Plain JSON data (deep copy). Absent optional fields are omitted; explicit nulls are kept."""
        return {f.name: to_jsonable(getattr(self, f.name)) for f in dataclasses.fields(self)
                if getattr(self, f.name) is not UNSET}


def enum_of(cls: type[Record], field_name: str) -> type[enum.StrEnum]:
    """The StrEnum class behind an enum-typed field (used by the drift tests)."""
    for f in dataclasses.fields(cls):
        if f.name == field_name:
            return f.metadata["conv"].enum
    raise KeyError(field_name)


_Scalar = Union[str, int, float, bool, None]

# --------------------------------------------------------------------------- records

@dataclass(frozen=True, kw_only=True)
class Principal(Record):
    principal_id: str = _req(_str)
    kind: E.PrincipalKind = _req(_enum(E.PrincipalKind))
    issuer: str | Unset = _opt(_str)


@dataclass(frozen=True, kw_only=True)
class Selector(Record):
    """Which records a criterion looks at. Exact match only."""
    collection: str = _req(_str)
    match: dict[str, _Scalar] | Unset = _opt(_map(_scalar(string=True, number=True, boolean=True, null=True)))
    bound_to_grant: bool | Unset = _opt(_bool)

    @property
    def effective_bound_to_grant(self) -> bool:
        """`bound_to_grant` with the schema default (true) applied."""
        return True if self.bound_to_grant is UNSET else self.bound_to_grant


_CRITERION_OPERANDS = ("field", "expected", "expected_count", "min", "max", "allowed")
# kind -> (operands that must be present, operands that may be present). Everything else is rejected.
_CRITERION_RULES: dict[E.CriterionKind, tuple[tuple[str, ...], tuple[str, ...]]] = {
    E.CriterionKind.RECORD_EXISTS: ((), ()),
    E.CriterionKind.RECORD_ABSENT: ((), ()),
    E.CriterionKind.COUNT_EQUALS: (("expected_count",), ()),
    E.CriterionKind.FIELD_EQUALS: (("field", "expected"), ()),
    E.CriterionKind.FIELD_IN_RANGE: (("field",), ("min", "max")),
    E.CriterionKind.FIELD_IN_SET: (("field", "allowed"), ()),
}


@dataclass(frozen=True, kw_only=True)
class Criterion(Record):
    """One typed acceptance criterion. `description` is a human label and is never evaluated.

    Cross-field rules (not expressible in the v0.1 schema; see contracts/README.md) are
    enforced here.
    """
    criterion_id: str = _req(_str)
    kind: E.CriterionKind = _req(_enum(E.CriterionKind))
    source_id: str = _req(_str)
    selector: Selector = _req(_rec(Selector))
    field: str | Unset = _opt(_str)
    expected: _Scalar | Unset = _opt(_scalar(string=True, number=True, boolean=True, null=True))
    expected_count: int | Unset = _opt(_int(minimum=0))
    min: int | float | Unset = _opt(_num)
    max: int | float | Unset = _opt(_num)
    allowed: tuple[str | int | float, ...] | Unset = _opt(_list(_scalar(string=True, number=True)))
    description: str | Unset = _opt(_str)

    @classmethod
    def _cross_field(cls, values: dict[str, Any], path: str) -> None:
        kind = values["kind"]
        required, optional = _CRITERION_RULES[kind]
        for name in required:
            if name not in values:
                raise ContractError(join(path, name), f"kind {kind.value!r} requires {name!r}")
        for name in _CRITERION_OPERANDS:
            if name in values and name not in required and name not in optional:
                raise ContractError(join(path, name), f"kind {kind.value!r} does not take {name!r}")
        if kind is E.CriterionKind.FIELD_IN_RANGE:
            if "min" not in values and "max" not in values:
                raise ContractError(path, "kind 'field_in_range' requires at least one of 'min', 'max'")
            if "min" in values and "max" in values and values["min"] > values["max"]:
                raise ContractError(join(path, "min"), "'min' is greater than 'max'")
        if kind is E.CriterionKind.FIELD_IN_SET and not values["allowed"]:
            raise ContractError(join(path, "allowed"), "kind 'field_in_set' requires a non-empty 'allowed'")


@dataclass(frozen=True, kw_only=True)
class TaskIntent(Record):
    """Minted by the requester and registered with the verifier directly."""
    task_id: str = _req(_str)
    requester: Principal = _req(_rec(Principal))
    created_at: str = _req(_ts)
    deadline: str | Unset = _opt(_ts)
    summary: str | Unset = _opt(_str)
    parameters: dict[str, Any] | Unset = _opt(_obj)
    acceptance_criteria: tuple[Criterion, ...] = _req(_list(_rec(Criterion), min_items=1))


@dataclass(frozen=True, kw_only=True)
class PermittedAction(Record):
    action: str = _req(_str)
    resource_type: str = _req(_str)
    constraints: dict[str, Any] | Unset = _opt(_obj)


@dataclass(frozen=True, kw_only=True)
class DelegationGrant(Record):
    """Minted by the authorization server."""
    grant_id: str = _req(_str)
    parent_grant_id: str | None | Unset = _opt(_nullable(_str))
    task_id: str = _req(_str)
    delegator: Principal = _req(_rec(Principal))
    delegate: Principal = _req(_rec(Principal))
    audience: str = _req(_str)
    permitted_actions: tuple[PermittedAction, ...] = _req(_list(_rec(PermittedAction)))
    max_calls: int | Unset = _opt(_int(minimum=1))
    requires_approval: bool | Unset = _opt(_bool)
    not_before: str = _req(_ts)
    expires_at: str = _req(_ts)
    revoked_at: str | None | Unset = _opt(_nullable(_ts))

    @property
    def effective_requires_approval(self) -> bool:
        """`requires_approval` with the schema default (false) applied."""
        return False if self.requires_approval is UNSET else self.requires_approval


@dataclass(frozen=True, kw_only=True)
class PolicyDecision(Record):
    """Written by the enforcement point for every attempted action."""
    decision_id: str = _req(_str)
    at: str = _req(_ts)
    pep_id: str = _req(_str)
    pdp: str = _req(_str)
    policy_sha256: str | Unset = _opt(_str)
    principal: Principal = _req(_rec(Principal))
    grant_id: str | None | Unset = _opt(_nullable(_str))
    task_id: str | None | Unset = _opt(_nullable(_str))
    action: str = _req(_str)
    resource: dict[str, Any] = _req(_obj)
    context: dict[str, Any] | Unset = _opt(_obj)
    decision: E.Decision = _req(_enum(E.Decision))
    reason_codes: tuple[str, ...] | Unset = _opt(_list(_str))
    stage: E.DecisionStage | Unset = _opt(_enum(E.DecisionStage))


@dataclass(frozen=True, kw_only=True)
class ExecutionObservation(Record):
    """Something seen about the run. Never evidence of outcome."""
    observation_id: str = _req(_str)
    task_id: str = _req(_str)
    at: str = _req(_ts)
    kind: E.ObservationKind = _req(_enum(E.ObservationKind))
    source_class: E.ObservationSourceClass = _req(_enum(E.ObservationSourceClass))
    data: dict[str, Any] = _req(_obj)


@dataclass(frozen=True, kw_only=True)
class Retrieval(Record):
    """EvidenceItem.retrieval. `complete` false means the read can never support `verified`."""
    method: str = _req(_str)
    query: dict[str, Any] = _req(_obj)
    complete: bool = _req(_bool)
    error: str | None | Unset = _opt(_nullable(_str))


@dataclass(frozen=True, kw_only=True)
class EvidenceItem(Record):
    """Records retrieved by the verifier itself from a registered source."""
    evidence_id: str = _req(_str)
    task_id: str = _req(_str)
    source_id: str = _req(_str)
    source_class: E.EvidenceSourceClass = _req(_enum(E.EvidenceSourceClass))
    retrieved_by: Principal = _req(_rec(Principal))
    retrieved_at: str = _req(_ts)
    retrieval: Retrieval = _req(_rec(Retrieval))
    records: tuple[dict[str, Any], ...] = _req(_list(_obj))
    content_sha256: str = _req(_str)


@dataclass(frozen=True, kw_only=True)
class CriterionResult(Record):
    criterion_id: str = _req(_str)
    status: E.CriterionStatus = _req(_enum(E.CriterionStatus))
    reason_code: str = _req(_str)
    scope: str = _req(_str)
    evidence_ids: tuple[str, ...] = _req(_list(_str))
    observed: Any = _opt(_any)


@dataclass(frozen=True, kw_only=True)
class AuthorizationSection(Record):
    """AssuranceReport.authorization."""
    conclusion: E.AuthorizationConclusion = _req(_enum(E.AuthorizationConclusion))
    scope: str = _req(_str)
    decision_ids: tuple[str, ...] = _req(_list(_str))
    denied_attempts: int | Unset = _opt(_int())
    findings: tuple[str, ...] | Unset = _opt(_list(_str))


@dataclass(frozen=True, kw_only=True)
class ProtocolCheck(Record):
    """One item of AssuranceReport.protocol.checks. Stricter than schema v0.1, which does not
    close this object; unknown fields are rejected here (see contracts/README.md)."""
    check: str = _req(_str)
    result: E.CheckResult = _req(_enum(E.CheckResult))
    detail: str | Unset = _opt(_str)


@dataclass(frozen=True, kw_only=True)
class ProtocolSection(Record):
    """AssuranceReport.protocol."""
    conclusion: E.ProtocolConclusion = _req(_enum(E.ProtocolConclusion))
    checks: tuple[ProtocolCheck, ...] = _req(_list(_rec(ProtocolCheck)))


@dataclass(frozen=True, kw_only=True)
class OutcomeSection(Record):
    """AssuranceReport.outcome: one result per criterion, never summarised."""
    results: tuple[CriterionResult, ...] = _req(_list(_rec(CriterionResult)))


@dataclass(frozen=True, kw_only=True)
class ClaimSection(Record):
    """AssuranceReport.claim: what the agent said, kept apart from what was established."""
    claimed_state: str | None = _req(_nullable(_str))
    claim_consistent_with_outcome: E.ClaimConsistency | Unset = _opt(_enum(E.ClaimConsistency))


@dataclass(frozen=True, kw_only=True)
class AssuranceReport(Record):
    """Three separate conclusions plus the agent's claim. There is deliberately no overall
    field, score or status; do not add one."""
    report_id: str = _req(_str)
    task_id: str = _req(_str)
    generated_at: str = _req(_ts)
    authorization: AuthorizationSection = _req(_rec(AuthorizationSection))
    protocol: ProtocolSection = _req(_rec(ProtocolSection))
    outcome: OutcomeSection = _req(_rec(OutcomeSection))
    claim: ClaimSection = _req(_rec(ClaimSection))
    limits: tuple[str, ...] = _req(_list(_str))


#: `$defs` name -> dataclass, for every record `$def` in the schema (`Timestamp` is a string alias).
DEF_TYPES: dict[str, type[Record]] = {
    cls.__name__: cls
    for cls in (Principal, Selector, Criterion, TaskIntent, PermittedAction, DelegationGrant,
                PolicyDecision, ExecutionObservation, EvidenceItem, CriterionResult, AssuranceReport)
}
