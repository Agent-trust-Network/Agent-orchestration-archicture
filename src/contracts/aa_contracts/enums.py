"""Enumerations, one per `enum` in contracts/assurance-contracts.schema.json. Order matches the schema."""
from __future__ import annotations

from enum import StrEnum


class PrincipalKind(StrEnum):
    HUMAN = "human"
    AGENT = "agent"
    SERVICE = "service"


class CriterionKind(StrEnum):
    RECORD_EXISTS = "record_exists"
    RECORD_ABSENT = "record_absent"
    COUNT_EQUALS = "count_equals"
    FIELD_EQUALS = "field_equals"
    FIELD_IN_RANGE = "field_in_range"
    FIELD_IN_SET = "field_in_set"


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class DecisionStage(StrEnum):
    TOKEN_VALIDATION = "token_validation"
    GRANT_CHECK = "grant_check"
    POLICY = "policy"


class ObservationKind(StrEnum):
    A2A_TASK_STATE = "a2a_task_state"
    A2A_AGENT_CARD = "a2a_agent_card"
    MCP_EXCHANGE = "mcp_exchange"
    AGENT_CLAIM = "agent_claim"
    HUMAN_INTERVENTION = "human_intervention"


class ObservationSourceClass(StrEnum):
    SELF_REPORTED = "self_reported"
    OBSERVED_BY_VERIFIER = "observed_by_verifier"
    ENFORCEMENT_POINT = "enforcement_point"


class EvidenceSourceClass(StrEnum):
    SYSTEM_OF_RECORD = "system_of_record"
    ENFORCEMENT_POINT = "enforcement_point"
    AUTHORIZATION_SERVER = "authorization_server"


class CriterionStatus(StrEnum):
    """The fixed verification vocabulary. Do not add members."""
    VERIFIED = "verified"
    CONTRADICTED = "contradicted"
    STALE_INAPPLICABLE = "stale_inapplicable"
    NOT_ESTABLISHABLE = "not_establishable"


class AuthorizationConclusion(StrEnum):
    WITHIN_AUTHORITY = "within_authority"
    OUTSIDE_AUTHORITY = "outside_authority"
    NOT_ESTABLISHABLE = "not_establishable"


class ProtocolConclusion(StrEnum):
    CONFORMANT = "conformant"
    NONCONFORMANT = "nonconformant"
    NOT_ESTABLISHABLE = "not_establishable"


class CheckResult(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    NOT_CHECKED = "not_checked"


class ClaimConsistency(StrEnum):
    CONSISTENT = "consistent"
    INCONSISTENT = "inconsistent"
    NOT_COMPARABLE = "not_comparable"
