"""The `limits` statements of a report: four fixed ones, then dynamic ones in a fixed order."""
from __future__ import annotations

import re

FIXED_LIMITS: tuple[str, ...] = (
    "A result means the record shows the stated criterion; it is not proof that the work is correct.",
    "Assumes an honest authorization server, enforcement point, system of record and verifier.",
    "Covers only the sources and enforcement point named here; other write paths are not covered.",
    "A system of record that omits records is detected only if the decision log names the record.",
)

#: AA-034. Added to every report whose decision log was read (dynamic, so that the four fixed
#: statements and the one-screen text stay as they are).
DECISION_LOG_LIMIT = ("The decision log is the enforcement point's own, as the verifier read it: a compromised "
                      "enforcement point, or one that does not log, is not detected, except where a write found in "
                      "the system of record under a task grant has no allowed decision.")


#: AA-046 (review R4-08, G06): the window that remains after AA-042, stated in every report. A
#: constant, so that the text report can print it whatever the report holds.
RESIDUAL_WINDOW_LIMIT = ("What was written or done after the verifier's reads began is not in this report: it is "
                         "after completed_at and after every as_of stated here. A later verification of the same "
                         "task sees it.")

#: what the text report prints in its place when the report does not carry DECISION_LOG_LIMIT
DECISION_LOG_NOT_READ = ("The enforcement point's decision log was not read by the verifier for this report; nothing "
                         "here says what the enforcement point decided.")

#: statements about what the caller put into its context (none of it is used). The engine adds
#: them last and the text report shows them last, so that a caller cannot push the verifier's own
#: statements out of the text by padding its context (review R3-05).
_CALLER_CAUSED = re.compile(r"(The caller (listed|supplied) |\d+ grant\(s\) listed by the caller |"
                            r"\d+ supplied observation\(s\) )")
#: how statements the verifier makes about its own reads and checks begin
_OWN_PREFIXES = ("For at least one criterion ", "Records of this task under an unlisted grant ", "The task's grant",
                 "The decision log ", "The enforcement point's decision log ", "Source ", "Sources named ",
                 "The verifier ", "The task window ", "Protocol checks ", "The agent's claim ",
                 "The enforcement point saw ")


def limit_rank(statement: str) -> int:
    """Order of the dynamic statements in the text report: 0 the verifier's own statements about
    its reads and checks, 1 anything else, 2 what the caller caused."""
    if _CALLER_CAUSED.match(statement):
        return 2
    return 0 if statement.startswith(_OWN_PREFIXES) else 1


#: contract v0.1 has no field for the intent's hash, so it travels as one `limits` entry of this
#: exact form: `intent_sha256=<64 hex>` (AA-028; proposed as a schema field)
INTENT_PREFIX = "intent_sha256="


def intent_limit(sha256_hex: str) -> str:
    return INTENT_PREFIX + sha256_hex


def intent_sha256_of(limits) -> str | None:
    """The intent hash a report carries, or None (reports made before AA-028)."""
    found = [s[len(INTENT_PREFIX):] for s in limits if isinstance(s, str) and s.startswith(INTENT_PREFIX)]
    return found[0] if len(found) == 1 else None


#: contract v0.1 has no field for the worker the requester registered either (AA-046): one
#: `limits` entry `expected_worker_sha256=<64 hex>`, the sha256 of the canonical JSON of
#: `{"task_id", "expected_worker": {"a2a_url", "principal_id"}}` (proposed as a schema field)
WORKER_PREFIX = "expected_worker_sha256="


def worker_limit(sha256_hex: str) -> str:
    return WORKER_PREFIX + sha256_hex


def worker_sha256_of(limits) -> str | None:
    found = [s[len(WORKER_PREFIX):] for s in limits if isinstance(s, str) and s.startswith(WORKER_PREFIX)]
    return found[0] if len(found) == 1 else None


def assemble(dynamic: list[str]) -> tuple[str, ...]:
    """Fixed statements first, then the dynamic ones, de-duplicated, order kept."""
    out: list[str] = []
    for s in list(FIXED_LIMITS) + list(dynamic):
        if s not in out:
            out.append(s)
    return tuple(out)
