"""The stable reason vocabulary. Every code the verifier can emit is defined here and nowhere else.

Outcome reason codes map to exactly one status (`OUTCOME_REASON_STATUS`); the report builder
refuses a result whose reason does not belong to its status.
"""
from __future__ import annotations

VERIFIED = "verified"
CONTRADICTED = "contradicted"
STALE = "stale_inapplicable"
NOT_ESTABLISHABLE = "not_establishable"

# --- verified
RECORD_PRESENT = "record_present"
RECORD_ABSENT_CONFIRMED = "record_absent_confirmed"
COUNT_MATCHES = "count_matches"
FIELD_MATCHES = "field_matches"
FIELD_WITHIN_RANGE = "field_within_range"
FIELD_IN_ALLOWED_SET = "field_in_allowed_set"

# --- contradicted
NO_MATCHING_RECORD = "no_matching_record"
RECORD_PRESENT_BUT_MUST_BE_ABSENT = "record_present_but_must_be_absent"
COUNT_MISMATCH = "count_mismatch"
FIELD_VALUE_MISMATCH = "field_value_mismatch"
FIELD_TYPE_MISMATCH = "field_type_mismatch"
FIELD_OUT_OF_RANGE = "field_out_of_range"
FIELD_NOT_IN_ALLOWED_SET = "field_not_in_allowed_set"

# --- stale_inapplicable
EVIDENCE_BOUND_TO_OTHER_GRANT = "evidence_bound_to_other_grant"
RECORD_PREDATES_TASK_WINDOW = "record_predates_task_window"
RECORD_POSTDATES_TASK_WINDOW = "record_postdates_task_window"
SNAPSHOT_PREDATES_TASK_ACTIVITY = "snapshot_predates_task_activity"
SNAPSHOT_PREDATES_COLLECTION = "snapshot_predates_collection"

# --- not_establishable
UNKNOWN_SOURCE = "unknown_source"
SOURCE_CLASS_NOT_SYSTEM_OF_RECORD = "source_class_not_system_of_record"
SOURCE_FETCH_FAILED = "source_fetch_failed"
SOURCE_INCOMPLETE = "source_incomplete"
SOURCE_MALFORMED = "source_malformed"
SOURCE_TIMEOUT = "source_timeout"
SOURCE_FILTER_VIOLATED = "source_filter_violated"
NO_GRANT_FOR_TASK = "no_grant_for_task"
INVALID_TASK_WINDOW = "invalid_task_window"
OTHER_GRANT_CHECK_INCOMPLETE = "other_grant_check_incomplete"
MATCHING_RECORD_UNSTAMPED = "matching_record_unstamped"
RECORD_TIMESTAMP_MISSING = "record_timestamp_missing"
NO_RECORD_TO_EVALUATE = "no_record_to_evaluate"
FIELD_MISSING = "field_missing"
FIELD_NOT_NUMERIC = "field_not_numeric"
GRANTS_NOT_ESTABLISHED = "grants_not_established"                # AA-026: the verifier's own grant read is not usable
SOURCE_TRUNCATED = "source_truncated"                            # the source said its answer is cut short
CRITERION_UNSATISFIABLE_SELECTOR = "criterion_unsatisfiable_selector"   # unknown field, or a value kind it never holds
COLLECTION_FIELDS_NOT_DECLARED = "collection_fields_not_declared"
TASK_RECORD_UNDER_UNKNOWN_GRANT = "task_record_under_unknown_grant"
SOURCE_CONTRADICTS_DECISION_LOG = "source_contradicts_decision_log"
VERIFIER_INTERNAL_ERROR = "verifier_internal_error"
#: AA-041: a record the verifier cannot canonicalise may be among the records the criterion selects
RECORD_UNREADABLE = "record_unreadable"
#: AA-042: the grant tree still differed after the last permitted round of collection
GRANTS_CHANGED_DURING_VERIFICATION = "grants_changed_during_verification"

OUTCOME_REASON_STATUS: dict[str, str] = {
    RECORD_PRESENT: VERIFIED, RECORD_ABSENT_CONFIRMED: VERIFIED, COUNT_MATCHES: VERIFIED,
    FIELD_MATCHES: VERIFIED, FIELD_WITHIN_RANGE: VERIFIED, FIELD_IN_ALLOWED_SET: VERIFIED,
    NO_MATCHING_RECORD: CONTRADICTED, RECORD_PRESENT_BUT_MUST_BE_ABSENT: CONTRADICTED,
    COUNT_MISMATCH: CONTRADICTED, FIELD_VALUE_MISMATCH: CONTRADICTED, FIELD_TYPE_MISMATCH: CONTRADICTED,
    FIELD_OUT_OF_RANGE: CONTRADICTED, FIELD_NOT_IN_ALLOWED_SET: CONTRADICTED,
    EVIDENCE_BOUND_TO_OTHER_GRANT: STALE, RECORD_PREDATES_TASK_WINDOW: STALE,
    RECORD_POSTDATES_TASK_WINDOW: STALE, SNAPSHOT_PREDATES_TASK_ACTIVITY: STALE,
    SNAPSHOT_PREDATES_COLLECTION: STALE,
    UNKNOWN_SOURCE: NOT_ESTABLISHABLE, SOURCE_CLASS_NOT_SYSTEM_OF_RECORD: NOT_ESTABLISHABLE,
    SOURCE_FETCH_FAILED: NOT_ESTABLISHABLE, SOURCE_INCOMPLETE: NOT_ESTABLISHABLE,
    SOURCE_MALFORMED: NOT_ESTABLISHABLE, SOURCE_TIMEOUT: NOT_ESTABLISHABLE,
    SOURCE_FILTER_VIOLATED: NOT_ESTABLISHABLE, NO_GRANT_FOR_TASK: NOT_ESTABLISHABLE,
    INVALID_TASK_WINDOW: NOT_ESTABLISHABLE, OTHER_GRANT_CHECK_INCOMPLETE: NOT_ESTABLISHABLE,
    MATCHING_RECORD_UNSTAMPED: NOT_ESTABLISHABLE, RECORD_TIMESTAMP_MISSING: NOT_ESTABLISHABLE,
    NO_RECORD_TO_EVALUATE: NOT_ESTABLISHABLE, FIELD_MISSING: NOT_ESTABLISHABLE,
    FIELD_NOT_NUMERIC: NOT_ESTABLISHABLE,
    GRANTS_NOT_ESTABLISHED: NOT_ESTABLISHABLE, SOURCE_TRUNCATED: NOT_ESTABLISHABLE,
    CRITERION_UNSATISFIABLE_SELECTOR: NOT_ESTABLISHABLE, COLLECTION_FIELDS_NOT_DECLARED: NOT_ESTABLISHABLE,
    TASK_RECORD_UNDER_UNKNOWN_GRANT: NOT_ESTABLISHABLE, SOURCE_CONTRADICTS_DECISION_LOG: NOT_ESTABLISHABLE,
    VERIFIER_INTERNAL_ERROR: NOT_ESTABLISHABLE,
    RECORD_UNREADABLE: NOT_ESTABLISHABLE, GRANTS_CHANGED_DURING_VERIFICATION: NOT_ESTABLISHABLE,
}
#: contradictions that more records, or more grants, can only confirm: a record that was read
#: violates the criterion, whatever else exists (COUNT_MISMATCH only when the count is too high)
MONOTONE_CONTRADICTIONS = frozenset({RECORD_PRESENT_BUT_MUST_BE_ABSENT, FIELD_VALUE_MISMATCH, FIELD_TYPE_MISMATCH,
                                     FIELD_OUT_OF_RANGE, FIELD_NOT_IN_ALLOWED_SET})
ALL_OUTCOME_REASONS = frozenset(OUTCOME_REASON_STATUS)

# --- authorization finding codes (each finding string is "<code>: <detail>")
AZ_NO_GRANT_FOR_TASK = "no_grant_for_task"
AZ_DECISION_LOG_INCOMPLETE = "decision_log_incomplete"
AZ_NO_ALLOWED_DECISION = "no_allowed_decision"
AZ_DENIED_ATTEMPT = "denied_attempt"
AZ_ALLOW_OUTSIDE_GRANT_WINDOW = "allow_outside_grant_window"
AZ_ALLOW_AFTER_REVOCATION = "allow_after_revocation"
AZ_ALLOW_WITHOUT_TASK_GRANT = "allow_without_task_grant"
AZ_ALLOW_ACTION_NOT_IN_GRANT = "allow_action_not_in_grant"
AZ_DECISION_TASK_MISMATCH = "decision_task_mismatch"
AZ_PEP_NOT_GRANT_AUDIENCE = "pep_not_grant_audience"
AZ_WRITE_WITHOUT_ALLOW_DECISION = "write_without_allow_decision"
AZ_WRITE_JOIN_NOT_POSSIBLE = "write_join_not_possible"
AZ_WRITE_EVIDENCE_INCOMPLETE = "write_evidence_incomplete"
AZ_GRANTS_NOT_ESTABLISHED = "grants_not_established"
AZ_EXPECTED_PEP_NOT_CONFIGURED = "expected_pep_not_configured"
AZ_PEP_NOT_EXPECTED = "pep_not_expected"
AZ_POLICY_NOT_EXPECTED = "policy_not_expected"
AZ_ALLOW_RECORD_INCONSISTENT = "allow_record_inconsistent"
AZ_DECISION_ID_CONFLICT = "decision_id_conflict"
AZ_DUPLICATE_DECISION_ID = "duplicate_decision_id"
AZ_SOURCE_CONTRADICTS_DECISION_LOG = "source_contradicts_decision_log"
AZ_VERIFIER_INTERNAL_ERROR = "verifier_internal_error"
AZ_ALLOW_PRINCIPAL_NOT_DELEGATE = "allow_principal_not_delegate"
AZ_ALLOW_VIOLATES_GRANT_CONSTRAINT = "allow_violates_grant_constraint"
AZ_ALLOW_CONSTRAINT_NOT_EVALUABLE = "allow_constraint_not_evaluable"
AZ_GRANT_CONSTRAINT_NOT_UNDERSTOOD = "grant_constraint_not_understood"
AZ_CALL_BUDGET_EXCEEDED = "call_budget_exceeded"
AZ_ALLOW_WITHOUT_APPROVAL = "allow_without_approval"
AZ_APPROVAL_NOT_ESTABLISHABLE = "approval_not_establishable"
AZ_ALLOW_OUTSIDE_TASK_WINDOW = "allow_outside_task_window"
AZ_INVALID_TASK_WINDOW = "invalid_task_window"
AZ_WRITE_DIFFERS_FROM_DECISION = "write_differs_from_decision"
AZ_WRITE_EVIDENCE_STALE = "write_evidence_stale"
AZ_WRITE_JOINED_BY_FIELDS = "write_joined_by_fields"
AZ_PARENT_GRANT_MISSING = "parent_grant_missing"
AZ_GRANT_ROOT_NOT_FROM_REQUESTER = "grant_root_not_from_requester"
AZ_GRANT_DELEGATOR_NOT_PARENT_DELEGATE = "grant_delegator_not_parent_delegate"
AZ_GRANT_NOT_DESCENDED_FROM_REQUESTER_ROOT = "grant_not_descended_from_requester_root"
AZ_GRANT_SELF_DELEGATION = "grant_self_delegation"
AZ_TASK_RECORD_UNDER_UNLISTED_GRANT = "task_record_under_unlisted_grant"
AZ_POLICY_NOT_UNIFORM = "policy_not_uniform"
AZ_DECISION_SOURCE_NOT_CONFIGURED = "decision_source_not_configured"       # AA-034
AZ_GRANT_TREE_EXCESSIVE = "grant_tree_excessive"                           # AA-035
AZ_UNLISTED_GRANT_CHECK_NOT_PERFORMED = "unlisted_grant_check_not_performed"
AZ_GRANTS_CHANGED_DURING_VERIFICATION = "grants_changed_during_verification"   # AA-042
#: AA-058: the decision log disagrees with records the enforcement point does not author
AZ_DECISION_TIME_INCONSISTENT = "decision_time_inconsistent"
AZ_ALLOW_WITHOUT_COUNTED_CALL = "allow_without_counted_call"
AZ_COUNTED_CALL_WITHOUT_DECISION = "counted_call_without_decision"

#: the inputs themselves are unreliable or missing: `not_establishable`, whatever else was found
AZ_UNRELIABLE = frozenset({AZ_NO_GRANT_FOR_TASK, AZ_GRANTS_NOT_ESTABLISHED, AZ_DECISION_LOG_INCOMPLETE,
                           AZ_EXPECTED_PEP_NOT_CONFIGURED, AZ_PEP_NOT_EXPECTED, AZ_POLICY_NOT_EXPECTED,
                           AZ_ALLOW_RECORD_INCONSISTENT, AZ_DECISION_ID_CONFLICT,
                           AZ_SOURCE_CONTRADICTS_DECISION_LOG, AZ_TASK_RECORD_UNDER_UNLISTED_GRANT,
                           AZ_VERIFIER_INTERNAL_ERROR, AZ_DECISION_SOURCE_NOT_CONFIGURED,
                           AZ_GRANTS_CHANGED_DURING_VERIFICATION, AZ_DECISION_TIME_INCONSISTENT})
#: findings that force `outside_authority` (unless an AZ_UNRELIABLE finding exists)
AZ_OUTSIDE = frozenset({AZ_ALLOW_OUTSIDE_GRANT_WINDOW, AZ_ALLOW_AFTER_REVOCATION, AZ_ALLOW_WITHOUT_TASK_GRANT,
                        AZ_ALLOW_ACTION_NOT_IN_GRANT, AZ_WRITE_WITHOUT_ALLOW_DECISION,
                        AZ_ALLOW_PRINCIPAL_NOT_DELEGATE, AZ_ALLOW_VIOLATES_GRANT_CONSTRAINT,
                        AZ_CALL_BUDGET_EXCEEDED, AZ_ALLOW_WITHOUT_APPROVAL, AZ_WRITE_DIFFERS_FROM_DECISION})
#: findings that prevent `within_authority` (conclusion `not_establishable` unless an AZ_OUTSIDE finding exists)
AZ_BLOCKING = frozenset({AZ_NO_ALLOWED_DECISION, AZ_DECISION_TASK_MISMATCH, AZ_PEP_NOT_GRANT_AUDIENCE,
                         AZ_WRITE_JOIN_NOT_POSSIBLE, AZ_WRITE_EVIDENCE_INCOMPLETE, AZ_WRITE_EVIDENCE_STALE,
                         AZ_ALLOW_CONSTRAINT_NOT_EVALUABLE, AZ_GRANT_CONSTRAINT_NOT_UNDERSTOOD,
                         AZ_APPROVAL_NOT_ESTABLISHABLE, AZ_ALLOW_OUTSIDE_TASK_WINDOW, AZ_INVALID_TASK_WINDOW,
                         AZ_POLICY_NOT_UNIFORM, AZ_PARENT_GRANT_MISSING, AZ_GRANT_ROOT_NOT_FROM_REQUESTER,
                         AZ_GRANT_DELEGATOR_NOT_PARENT_DELEGATE, AZ_GRANT_NOT_DESCENDED_FROM_REQUESTER_ROOT,
                         AZ_GRANT_TREE_EXCESSIVE, AZ_ALLOW_WITHOUT_COUNTED_CALL, AZ_COUNTED_CALL_WITHOUT_DECISION})
#: findings that are information only
AZ_INFO = frozenset({AZ_DENIED_ATTEMPT, AZ_DUPLICATE_DECISION_ID, AZ_WRITE_JOINED_BY_FIELDS,
                     AZ_GRANT_SELF_DELEGATION, AZ_UNLISTED_GRANT_CHECK_NOT_PERFORMED})
ALL_AUTHORIZATION_FINDINGS = AZ_UNRELIABLE | AZ_OUTSIDE | AZ_BLOCKING | AZ_INFO


def finding_rank(finding: str) -> int:
    """Order for display: unreliable inputs, outside, blocking, information."""
    code = finding.split(":", 1)[0]
    return 0 if code in AZ_UNRELIABLE else 1 if code in AZ_OUTSIDE else 2 if code in AZ_BLOCKING else 3


# --- protocol check names (AA-019, AA-020, AA-046), in the order they are reported
PC_WORKER_REGISTERED = "observed_server_registered_by_requester"          # AA-046
PC_CARD = "a2a_agent_card_declares_expected_version"
PC_VERSION_REFUSED = "a2a_wrong_version_refused"
PC_TASK_FOUND = "a2a_task_found_for_task_id"
PC_DELEGATION = "a2a_delegation_names_task_and_grant"                     # AA-046
PC_TERMINAL_STATE = "a2a_task_reached_terminal_state"
PC_LEGAL_SEQUENCE = "a2a_state_sequence_legal"
PC_TIMES = "a2a_timestamps_within_task_window"                            # AA-046
PC_CLAIM = "a2a_claim_artifact_well_formed"
PC_CLAIM_STATE = "a2a_claim_state_agrees_with_task_state"                 # AA-046
PC_SELF_REPORTED = "self_reported_agrees_with_observed"
PC_WORKER_GRANT = "registered_worker_holds_task_grant"                    # AA-046
PC_MCP_EXCHANGE = "mcp_exchange_observed"
PC_MCP_VERSION = "mcp_version_equals_expected"
PC_MCP_HEADERS = "mcp_tool_calls_carry_required_headers"
PC_MCP_DECISIONS = "mcp_exchanges_match_decisions"
PC_ACTIVITY_BY_WORKER = "task_activity_by_registered_worker"              # AA-046
PC_CORROBORATED = "worker_activity_corroborated"                          # AA-046
ALL_PROTOCOL_CHECKS = (PC_WORKER_REGISTERED, PC_CARD, PC_VERSION_REFUSED, PC_TASK_FOUND, PC_DELEGATION,
                       PC_TERMINAL_STATE, PC_LEGAL_SEQUENCE, PC_TIMES, PC_CLAIM, PC_CLAIM_STATE, PC_SELF_REPORTED,
                       PC_WORKER_GRANT, PC_MCP_EXCHANGE, PC_MCP_VERSION, PC_MCP_HEADERS, PC_MCP_DECISIONS,
                       PC_ACTIVITY_BY_WORKER, PC_CORROBORATED)
#: optional: `not_checked` never prevents `conformant` (there is nothing to check: the worker serves
#: no state history or no timestamp; nothing self-reported was supplied). The text report shows
#: such a check as a caveat.
OPTIONAL_PROTOCOL_CHECKS = (PC_LEGAL_SEQUENCE, PC_TIMES, PC_SELF_REPORTED)
#: required: `not_checked` because the observation could not be made (no worker registered, source
#: not configured, not readable, no task, nothing that corroborates) gives `not_establishable`.
#: Stated in the check's detail ("does not apply") where a required check has nothing to look at
#: and that is itself established: the four MCP checks and `task_activity_by_registered_worker`
#: when a whole exchange read and a whole decision log show no exchange and no decision of the
#: task (then `worker_activity_corroborated` decides), and `a2a_claim_state_agrees_with_task_state`
#: when there is no well-formed claim (then `a2a_claim_artifact_well_formed` decides).
REQUIRED_PROTOCOL_CHECKS = tuple(c for c in ALL_PROTOCOL_CHECKS if c not in OPTIONAL_PROTOCOL_CHECKS)
