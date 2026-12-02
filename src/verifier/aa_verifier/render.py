"""Plain-text rendering of a report: three separate sections, the claim line and the limits.
No colour, no combined verdict, no percentages. ASCII, at most 100 columns.

Nothing that did not originate in this package can add a line or a control character: every
value is escaped before it is printed. A character outside printable ASCII becomes a backslash
escape (`\\n`, `\\r`, `\\t`, `\\x1b`, `\\u2028`), and a backslash becomes two, so an escape in the
text is never something a value carried.

The second line names the intent the report was evaluated against (its canonical sha256, taken
from the report), and under every criterion line stands what that criterion asked (kind,
operands and selector, taken from the result's scope), so a reader can tell a weakened intent
from the one the requester registered (review F-04). An intent whose hash differs from the one
the report carries is refused.

What is cut and what is not (AA-043, review R3-05):

  * LIMITS is never cut. First the four fixed statements, printed from this package's own
    constants whatever the report holds; then what the enforcement point's decision log does and
    does not establish (or that it was not read); each whole, word-wrapped with a hanging indent.
    Then the dynamic statements, whole and wrapped: the verifier's own statements about its
    reads and checks first, what the caller caused last, at most `MAX_DYNAMIC_LIMITS` of them,
    followed by `(N more limits in the JSON report)` if there are more.
  * `asked:` lines wrap (at most `MAX_ASKED_LINES` lines, then a line that says so).
  * One-line fields (the title, the authorization scope, each finding, each protocol check, each
    criterion's result line) are cut to the line with `...`; the JSON report has them whole. At
    most `MAX_FINDINGS` findings are listed, then `(N more finding(s) in the JSON report)`.
  * PROTOCOL shows the conclusion, one line of counts (pass, fail, not checked), and the checks
    that did not pass, failures first, at most `MAX_PROTOCOL_CHECKS` of them, then
    `(N more check(s) that did not pass in the JSON report)`. A check that passed is counted, not
    listed (AA-019: the checks do not fit the screen the three conclusions share).
  * Then (AA-046, review R4-08) the caveats: what a reader must know about a check that passed or
    was skipped without preventing the conclusion (the worker served no state history, no
    timestamp, the enforcement point recorded no MCP request), each wrapped to at most
    `MAX_CAVEAT_LINES` lines, at most `MAX_CAVEATS` of them, then a line that counts the rest. A
    skipped check that is shown as a caveat is not also listed among the checks that did not pass.
  * Then the scope of the protocol conclusion, WHOLE, never cut: which server was observed and
    who registered it, that the A2A facts are that server's own answers, what was corroborated by
    records the worker does not control, and that the content of the delegation is not shown. It
    is taken from the report; a report that carries none gets a fixed sentence that says so.
  * The line under INTENT names the worker registration the report was evaluated against (its
    sha256), or says that the requester registered none.
  * Everything above LIMITS is at most `MAX_ABOVE_LIMITS` lines for six criteria."""
from __future__ import annotations

import aa_contracts as aa

from .limits import (DECISION_LOG_LIMIT, DECISION_LOG_NOT_READ, FIXED_LIMITS, INTENT_PREFIX, RESIDUAL_WINDOW_LIMIT,
                     WORKER_PREFIX, intent_sha256_of, limit_rank, worker_sha256_of)
from .protocol import CAVEAT_PREFIX, SCOPE_NOT_STATED, SCOPE_PREFIX, STATE_NAMES

WIDTH = 100
_RULE = "-" * 72
MAX_FINDINGS = 5
#: protocol checks listed one per line: those that did not pass, failures first (AA-019)
MAX_PROTOCOL_CHECKS = 3
#: caveats of checks that did not fail (AA-046), each at most MAX_CAVEAT_LINES lines
MAX_CAVEATS = 3
MAX_CAVEAT_LINES = 2
MAX_DYNAMIC_LIMITS = 12
#: everything above LIMITS for six criteria (AA-043: 36; AA-046 adds the WORKER line, the scope of
#: the protocol conclusion, whole, and up to MAX_CAVEATS caveats of MAX_CAVEAT_LINES lines and a
#: count line). A promise pinned by tests, not a cut: nothing above LIMITS is dropped to keep it.
MAX_ABOVE_LIMITS = 50
MAX_ASKED_LINES = 12
#: a dynamic statement longer than this is cut, and says by how much
MAX_STATEMENT_CHARS = 800
_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\"}


def _escape(text: object) -> str:
    out: list[str] = []
    for ch in str(text):
        if ch in _NAMED:
            out.append(_NAMED[ch])
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            cp = ord(ch)
            out.append("\\x%02x" % cp if cp < 0x100 else "\\u%04x" % cp if cp < 0x10000 else "\\U%08x" % cp)
    return "".join(out)


def _clean(text: object, limit: int = WIDTH) -> str:
    """Escaped and cut to `limit` characters."""
    s = _escape(text)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def _line(text: str) -> str:
    """A one-line field: already escaped parts, cut to the width."""
    return text if len(text) <= WIDTH else text[:WIDTH - 3] + "..."


def _wrap(prefix: str, text: object, indent: str, max_lines: int | None = None) -> list[str]:
    """`prefix` + the escaped text, wrapped at spaces to WIDTH columns; continuation lines start
    with `indent`. A word too long for a line is broken after a comma or semicolon if there is
    one, else where the line ends. Nothing is dropped unless `max_lines` is reached, and then the
    last line says so."""
    lines: list[str] = []
    cur, empty = prefix, True
    for word in _escape(text).split():
        while word:
            room = WIDTH - len(cur) - (0 if empty else 1)
            if len(word) <= room:
                cur += ("" if empty else " ") + word
                empty, word = False, ""
            elif not empty and (len(word) <= WIDTH - len(indent) or room < 24):
                lines.append(cur)
                cur, empty = indent, True
            else:
                cut = max(word.rfind(",", 0, room), word.rfind(";", 0, room)) + 1
                cut = cut if cut > 0 else room
                lines.append(cur + ("" if empty else " ") + word[:cut])
                cur, empty, word = indent, True, word[cut:]
    if not empty or not lines:
        lines.append(cur.rstrip() if empty else cur)
    if max_lines is not None and len(lines) > max_lines:
        lines = lines[:max_lines - 1] + [indent + "(cut here; the JSON report has the rest)"]
    return lines


def render_text(report: aa.AssuranceReport, intent: aa.TaskIntent) -> str:
    if not isinstance(report, aa.AssuranceReport) or not isinstance(intent, aa.TaskIntent):
        raise ValueError("render_text takes an AssuranceReport and the registered TaskIntent")
    if report.task_id != intent.task_id:
        raise ValueError("the report and the intent are for different tasks")
    ids = [c.criterion_id for c in intent.acceptance_criteria]
    if [r.criterion_id for r in report.outcome.results] != ids:
        raise ValueError("the report does not carry one result per criterion of this intent")

    recorded = intent_sha256_of(report.limits)
    if recorded is not None and recorded != aa.canonical_sha256(intent):
        raise ValueError("the report was evaluated against an intent with other content (intent_sha256 differs)")

    out: list[str] = []
    out.append(_line(f"ASSURANCE RECORD  task {_clean(report.task_id, 30)}  generated "
                     f"{_clean(report.generated_at, 40)}"))
    out.append(_line(f"INTENT sha256 {recorded if recorded is not None else 'not recorded in this report'}"))
    worker = worker_sha256_of(report.limits)
    out.append(_line(f"WORKER sha256 {_clean(worker, 64)} (by the requester)" if worker is not None
                     else "WORKER none registered by the requester for this task"))

    az = report.authorization
    out.append(_RULE)
    out.append(_line(f"AUTHORIZATION: {az.conclusion.value}"))
    out.append(_line(f"  scope: {_escape(az.scope)}"))
    denied = az.denied_attempts if az.denied_attempts is not aa.UNSET else 0
    out.append(_line(f"  decisions considered: {len(az.decision_ids)}   denied attempts: {denied}"))
    findings = list(az.findings) if az.findings is not aa.UNSET else []
    for f in findings[:MAX_FINDINGS]:
        out.append(_line(f"  - {_escape(f)}"))
    if len(findings) > MAX_FINDINGS:
        out.append(_line(f"  - ({len(findings) - MAX_FINDINGS} more finding(s) in the JSON report)"))

    out.append(_RULE)
    out.append(_line(f"PROTOCOL: {report.protocol.conclusion.value}"))
    checks = list(report.protocol.checks)
    count = {r: sum(1 for c in checks if c.result is r) for r in aa.CheckResult}
    out.append(_line(f"  checks: {len(checks)}   pass {count[aa.CheckResult.PASS]}   fail {count[aa.CheckResult.FAIL]}"
                     f"   not checked {count[aa.CheckResult.NOT_CHECKED]}   (each with its detail in the JSON report)"))
    # what did not pass, failures first; a check that passed is counted above and listed in the JSON report
    caveats = [s[len(CAVEAT_PREFIX):] for s in report.limits if isinstance(s, str) and s.startswith(CAVEAT_PREFIX)]
    as_caveat = {text.split(" ", 1)[0] for text in caveats}          # a skipped check shown as a caveat below
    open_ = [c for c in checks if c.result is aa.CheckResult.FAIL] + \
            [c for c in checks if c.result is aa.CheckResult.NOT_CHECKED and c.check not in as_caveat]
    for c in open_[:MAX_PROTOCOL_CHECKS]:
        detail = f"  ({_escape(c.detail)})" if c.detail is not aa.UNSET else ""
        out.append(_line(f"  {c.result.value:<11} {_escape(c.check)}{detail}"))
    if len(open_) > MAX_PROTOCOL_CHECKS:
        out.append(_line(f"  ({len(open_) - MAX_PROTOCOL_CHECKS} more check(s) that did not pass in the JSON report)"))
    for text in caveats[:MAX_CAVEATS]:
        out.extend(_wrap("  caveat      ", text, " " * 14, MAX_CAVEAT_LINES))
    if len(caveats) > MAX_CAVEATS:
        out.append(_line(f"  ({len(caveats) - MAX_CAVEATS} more caveat(s) in the JSON report)"))
    # the scope, whole: what this conclusion covers and what it does not (AA-046)
    scopes = [s for s in report.limits if isinstance(s, str) and s.startswith(SCOPE_PREFIX)]
    scope = scopes[0] if len(scopes) == 1 else SCOPE_NOT_STATED
    out.extend(_wrap("  scope: ", scope[len(SCOPE_PREFIX):], "    "))

    out.append(_RULE)
    out.append(_line(f"OUTCOME: {len(ids)} criteria, each stands alone; there is no combined result"))
    width = min(max((len(_clean(i, 28)) for i in ids), default=0), 28)
    for r in report.outcome.results:
        out.append(_line(f"  {_clean(r.criterion_id, 28):<{width}}  {r.status.value:<18}  {_clean(r.reason_code, 40)}"
                         f"  [evidence items: {len(r.evidence_ids)}]"))
        out.extend(_wrap("      asked: ", r.scope.split("; source=", 1)[0], " " * 13, MAX_ASKED_LINES))

    out.append(_RULE)
    claim = report.claim
    if claim.claimed_state is None:
        said = "none recorded"
    elif claim.claimed_state in STATE_NAMES:
        said = claim.claimed_state
    else:
        said = f"unrecognised value, {len(str(claim.claimed_state))} chars"
    compared = claim.claim_consistent_with_outcome
    compared_text = compared.value.replace("_", " ") if compared is not aa.UNSET else "not compared"
    out.extend(_wrap("", f"CLAIM (agent's statement, not evidence): {said}; compared with outcome results: "
                         f"{compared_text}", "  "))

    out.append(_RULE)
    out.append("LIMITS")
    # the fixed statements come from this package, not from the report: nothing can displace them
    for s in FIXED_LIMITS:
        out.extend(_wrap("  - ", s, "    "))
    out.extend(_wrap("  - ", DECISION_LOG_LIMIT if DECISION_LOG_LIMIT in report.limits else DECISION_LOG_NOT_READ, "    "))
    out.extend(_wrap("  - ", RESIDUAL_WINDOW_LIMIT, "    "))           # AA-046: stated whatever the report holds
    dynamic = [s for s in report.limits if s not in FIXED_LIMITS and s not in (DECISION_LOG_LIMIT, RESIDUAL_WINDOW_LIMIT)
               and not s.startswith((INTENT_PREFIX, WORKER_PREFIX, SCOPE_PREFIX, CAVEAT_PREFIX))]
    dynamic.sort(key=limit_rank)                       # stable: the report's order within a class
    for s in dynamic[:MAX_DYNAMIC_LIMITS]:
        if len(s) > MAX_STATEMENT_CHARS:
            s = s[:MAX_STATEMENT_CHARS] + f" [{len(s) - MAX_STATEMENT_CHARS} more characters in the JSON report]"
        out.extend(_wrap("  - ", s, "    "))
    if len(dynamic) > MAX_DYNAMIC_LIMITS:
        out.append(f"  - ({len(dynamic) - MAX_DYNAMIC_LIMITS} more limits in the JSON report)")
    return "\n".join(out) + "\n"
