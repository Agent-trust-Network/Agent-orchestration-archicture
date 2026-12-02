"""Agent Assurance contracts v0.1: typed records shared by every component.

Normative schema: contracts/assurance-contracts.schema.json. See contracts/README.md.
"""
from .enums import (AuthorizationConclusion, CheckResult, ClaimConsistency, CriterionKind, CriterionStatus,
                    Decision, DecisionStage, EvidenceSourceClass, ObservationKind, ObservationSourceClass,
                    PrincipalKind, ProtocolConclusion)
from .errors import ContractError
from .models import (DEF_TYPES, UNSET, AssuranceReport, AuthorizationSection, ClaimSection, Criterion,
                     CriterionResult, DelegationGrant, EvidenceItem, ExecutionObservation, OutcomeSection,
                     PermittedAction, PolicyDecision, Principal, ProtocolCheck, ProtocolSection, Record,
                     Retrieval, Selector, TaskIntent, Unset)
from .schema import SCHEMA_PATH, check_schema_supported, load_schema, validate
from .util import (canonical_json, canonical_sha256, ensure_json, format_ts, new_id, normalize_numbers,
                   parse_json, parse_ts, sha256_hex, to_jsonable, utc_now)

SCHEMA_VERSION = "0.1"

__all__ = [
    "SCHEMA_VERSION", "SCHEMA_PATH", "ContractError", "Record", "UNSET", "Unset", "DEF_TYPES",
    "Principal", "Selector", "Criterion", "TaskIntent", "PermittedAction", "DelegationGrant", "PolicyDecision",
    "ExecutionObservation", "EvidenceItem", "Retrieval", "CriterionResult", "AssuranceReport",
    "AuthorizationSection", "ProtocolSection", "ProtocolCheck", "OutcomeSection", "ClaimSection",
    "PrincipalKind", "CriterionKind", "Decision", "DecisionStage", "ObservationKind", "ObservationSourceClass",
    "EvidenceSourceClass", "CriterionStatus", "AuthorizationConclusion", "ProtocolConclusion", "CheckResult",
    "ClaimConsistency",
    "validate", "load_schema", "check_schema_supported",
    "canonical_json", "canonical_sha256", "sha256_hex", "normalize_numbers", "parse_json", "ensure_json",
    "to_jsonable", "new_id", "utc_now", "parse_ts", "format_ts",
]
