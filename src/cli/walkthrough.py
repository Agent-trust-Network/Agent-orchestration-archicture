"""Readable walkthrough of one stored scenario directory (`runs/<run>/<Sn>/`).

Everything printed here is read from the JSON records the end-to-end runner wrote. The
assurance report itself is rendered by the verifier's own `render_text` and printed unchanged
(its lines may be up to 100 columns; everything else stays under 80). This module draws no
conclusion of its own and never combines the three conclusions.
"""
from __future__ import annotations

import json
import pathlib
import sys
import textwrap
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _p in (str(ROOT / "verifier"), str(ROOT / "contracts")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import aa_contracts as aa  # noqa: E402
from aa_verifier import render_text  # noqa: E402

from . import scenarios  # noqa: E402

WIDTH = 79
RULE = "=" * 72

KIND_BY_SOURCE_CLASS = {
    "system_of_record": "system-of-record evidence",
    "enforcement_point": "enforcement record",
    "authorization_server": "enforcement record (grants)",
}


class StoredRunError(Exception):
    """The directory does not hold what a walkthrough needs."""


# ------------------------------------------------------------------ small helpers

def clean(value: object, limit: int = 200) -> str:
    """Printable ASCII only, one line, bounded: a stored value can never add lines."""
    s = "".join(ch if " " <= ch <= "~" else "?" for ch in str(value))
    return s if len(s) <= limit else s[:limit - 3] + "..."


def wrap(text: str, indent: str = "   ", hang: str | None = None) -> list[str]:
    return textwrap.wrap(text, WIDTH, initial_indent=indent,
                         subsequent_indent=indent if hang is None else hang,
                         break_long_words=False, break_on_hyphens=False) or [indent.rstrip()]


def _state(name: object) -> str:
    s = clean(name, 40)
    return s.removeprefix("TASK_STATE_").lower() if s.startswith("TASK_STATE_") else s


def _short(ident: object, keep: int = 8) -> str:
    """`grant-90e11a32...` style: prefix and the first hex characters."""
    s = clean(ident, 80)
    head, sep, tail = s.partition("-")
    return f"{head}{sep}{tail[:keep]}" if sep and len(tail) > keep else s


def _read(path: pathlib.Path, required: bool = True) -> Any:
    if not path.is_file():
        if required:
            raise StoredRunError(f"{path} is missing")
        return None
    try:
        return json.loads(path.read_text())
    except ValueError as e:
        raise StoredRunError(f"{path} is not JSON: {e}") from None


class Out:
    def __init__(self, color: bool = False):
        self.lines: list[str] = []
        self.color = color

    def head(self, text: str) -> None:
        self.lines.append("")
        self.lines.append(f"\x1b[1m{text}\x1b[0m" if self.color else text)

    def source(self, component: str, kind: str) -> None:
        self.lines.extend(wrap(f"source: {component}", "   ", "           "))
        self.lines.extend(wrap(f"kind:   {kind}", "   ", "           "))

    def add(self, text: str = "", indent: str = "   ", hang: str | None = None) -> None:
        if not text:
            self.lines.append("")
        else:
            self.lines.extend(wrap(text, indent, hang))

    def raw(self, text: str) -> None:
        self.lines.extend(text.splitlines())

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


# ------------------------------------------------------------------ loading

def load(scn_dir: pathlib.Path) -> dict[str, Any]:
    scn_dir = pathlib.Path(scn_dir)
    result = _read(scn_dir / "scenario_result.json", required=False) or {}
    if not (scn_dir / "report.json").is_file():
        why = result.get("harness_error") or "no report.json"
        raise StoredRunError(f"{scn_dir} holds no assurance report ({clean(why)})")
    return {
        "dir": scn_dir,
        "result": result,
        "intent": _read(scn_dir / "intent.json"),
        "report": _read(scn_dir / "report.json"),
        "evidence": _read(scn_dir / "evidence.json", required=False) or {"items": []},
        "decisions": _read(scn_dir / "decisions.json", required=False) or {"records": [], "complete": False},
        "grants": _read(scn_dir / "grants.json", required=False) or {"records": [], "complete": False},
        "bypass": _read(scn_dir / "bypass.json", required=False),
    }


def scenario_dirs(run_dir: pathlib.Path) -> list[pathlib.Path]:
    """The scenario directories of a run directory, in scenario order; or the directory itself
    if it is one scenario."""
    run_dir = pathlib.Path(run_dir)
    if (run_dir / "report.json").is_file():
        return [run_dir]
    found = [p for p in run_dir.iterdir() if p.is_dir() and p.name[:1] == "S" and p.name[1:].isdigit()] \
        if run_dir.is_dir() else []
    return sorted(found, key=lambda p: int(p.name[1:]))


# ------------------------------------------------------------------ sections

def _criterion_text(c: dict[str, Any], with_place: bool) -> str:
    kind = clean(c.get("kind"), 30)
    sel = c.get("selector") or {}
    match = ", ".join(f"{clean(k, 30)}={clean(v, 30)}" for k, v in sorted((sel.get("match") or {}).items()))
    where = f"where {match}" if match else "any record"
    if with_place:
        where = f"in {clean(sel.get('collection'), 30)} of {clean(c.get('source_id'), 20)} {where}"
    if kind == "count_equals":
        n = c.get("expected_count")
        what = f"exactly {n} record{'' if n == 1 else 's'} {where}"
    elif kind == "field_equals":
        what = f"{clean(c.get('field'), 30)} = {clean(json.dumps(c.get('expected')), 40)} {where}"
    elif kind == "record_absent":
        what = f"no record {where}"
    else:
        what = where
    return f"{kind:<13} {what}"


def section_asked(out: Out, d: dict[str, Any]) -> None:
    intent = d["intent"]
    out.head("1. WHAT WAS ASKED")
    req = (intent.get("requester") or {}).get("principal_id", "requester")
    out.source(f"{clean(req, 30)} (the requester; the harness plays this role)",
               "the request. Not a claim and not evidence: it is what the results below are "
               "measured against. The requester registers it with the verifier directly; the "
               "agents never supply the criteria.")
    out.add(f"task {clean(intent.get('task_id'), 60)}", "     ")
    out.add(clean(intent.get("summary", "")), "     ")
    p = intent.get("parameters") or {}
    lines = "; ".join(f"{ln.get('qty')} x {clean(ln.get('sku'), 20)} at {ln.get('unit_minor')}"
                      for ln in p.get("lines") or [] if isinstance(ln, dict))
    if p:
        out.add(f"parameters: vendor {clean(p.get('vendor_id'), 20)}, {clean(p.get('currency'), 8)}, "
                f"{lines} (minor units)", "     ")
    crit = intent.get("acceptance_criteria") or []
    places = {(clean(c.get("source_id"), 20), clean((c.get("selector") or {}).get("collection"), 30)) for c in crit}
    shared = len(places) == 1
    place = "; all on collection {1} of source {0}".format(*next(iter(places))) if shared else ""
    out.add(f"{len(crit)} typed criteria, each evaluated on its own{place}:", "     ", "       ")
    width = min(max((len(clean(c.get("criterion_id"), 24)) for c in crit), default=0), 24)
    for c in crit:
        out.add(f"{clean(c.get('criterion_id'), 24):<{width}}  {_criterion_text(c, not shared)}",
                "     ", " " * (7 + width))


def _setup_lines(cfg: dict[str, Any], result: dict[str, Any]) -> list[str]:
    lines = []
    for f in cfg.get("worker_faults") or []:
        lines.append(f"worker started with fault flag {clean(f, 60)}")
    for f in cfg.get("coordinator_faults") or []:
        lines.append(f"coordinator run with fault flag {clean(f, 60)}")
    if "qty" in cfg:
        lines.append(f"the requester asks for quantity {cfg['qty']} (above the grant's amount ceiling)")
    if cfg.get("proxy") == "revoke_root_after_token":
        hook = result.get("proxy_hook") or {}
        lines.append("the harness, as the requester, revoked the root grant after the worker redeemed "
                     f"its grant and before its first call (revoke answered HTTP {hook.get('revoke_http_status')})")
    for key in ("pre_fault", "post_fault"):
        if cfg.get(key):
            when = "before the work" if key == "pre_fault" else "after the work, before verification"
            lines.append(f"ERP audit API fault switched on {when}: "
                         + ", ".join(f"{clean(k, 30)}={clean(v, 20)}" for k, v in cfg[key].items()))
    if cfg.get("bypass"):
        lines.append("after the work, the harness called the ERP write API directly, twice")
    return lines


def section_did(out: Out, d: dict[str, Any]) -> None:
    result, cfg = d["result"], d["result"].get("config") or {}
    coord = result.get("coordinator") or {}
    out.head("2. WHAT THE AGENTS DID")

    setup = _setup_lines(cfg, result)
    out.add("a. How this run was set up")
    out.source("harness (scenario switches)", "setup. Not evidence. The agents are scripted, not LLM-driven.")
    for line in setup or ["no fault switched on: both agents follow their script"]:
        out.add(line, "     - ", "       ")

    out.add()
    out.add("b. A2A task states")
    out.source("coordinator-py (what it says it received from worker-ts)", "claim (self-reported)")
    states = [_state(s) for s in coord.get("states") or []]
    out.add(" -> ".join(states) if states else "no A2A task was created", "     ")
    if coord.get("error"):
        detail = f" ({clean(coord.get('detail'), 120)})" if coord.get("detail") else ""
        out.add(f"coordinator reported: {clean(coord['error'], 60)}{detail}", "     ", "       ")
    if "verifier_observations" not in result:                 # a run stored before AA-019: the harness adapter
        out.source("the verifier's own GetTask on worker-ts (collected by the harness)",
                   "observation by the verifier. Used for the PROTOCOL conclusion only.")
    probe = result.get("verifier_get_task") or {}
    if "verifier_observations" in result:
        # AA-019: the verifier's own A2A observer (its own credential on the worker), not a harness adapter
        own = [o.get("data") or {} for o in result.get("verifier_observations") or []]
        out.source("the verifier's own A2A observer on worker-ts (GetTask with its read-only credential)",
                   "observation by the verifier. Used for the PROTOCOL conclusion only.")
        tasks = [x for x in own if x.get("probe") == "get_task" and x.get("found")]
        lookup = next((x for x in own if x.get("probe") == "task_lookup"), {})
        for t in tasks:
            hist = t.get("state_history") or []
            seen = " -> ".join(_state(h.get("state")) for h in hist) if hist else "no state history served"
            out.add(f"{_state(t.get('state'))} (A2A {clean(t.get('a2a_version'), 8)}, HTTP {t.get('http_status')}); "
                    f"the worker's state history: {seen}", "     ", "       ")
        if not tasks:
            why = lookup.get("error") or ("the worker reports no A2A task for this task id" if lookup.get("ok")
                                          else "the observer made no observation")
            out.add(f"no task read: {clean(why, 100)}", "     ")
        calls = [e.get("data") or {} for e in result.get("mcp_exchanges") or []]
        out.source("erp-mcp (its record of each MCP request, read with the verifier's credential)",
                   "enforcement record. Used for the PROTOCOL conclusion only.")
        out.add(f"{len(calls)} MCP request(s) recorded for this task"
                + (": " + ", ".join(clean(c.get("tool") or c.get("method"), 24) for c in calls[:8]) if calls else ""),
                "     ", "       ")
    elif probe.get("state"):
        out.add(f"{_state(probe['state'])} (A2A {clean(probe.get('a2a_version_sent'), 8)}, "
                f"HTTP {probe.get('http_status')})", "     ")
    elif probe.get("skipped"):
        out.add(f"not made: {clean(probe['skipped'], 100)}", "     ")
    else:
        out.add(f"no answer: {clean(probe.get('error') or probe.get('jsonrpc_error') or 'no state returned', 100)}",
                "     ")

    out.add()
    out.add("c. Grants")
    grants = d["grants"]
    out.source("authorization server (simulated), read with the verifier's credential",
               "enforcement record (the authority that calls are checked against)")
    if not grants.get("records"):
        out.add("no grant on record for the task", "     ")
    for g in grants.get("records") or []:
        who = f"{clean((g.get('delegator') or {}).get('principal_id'), 24)} -> " \
              f"{clean((g.get('delegate') or {}).get('principal_id'), 24)}"
        acts = []
        for a in g.get("permitted_actions") or []:
            c = a.get("constraints") or {}
            limit = f" up to {c['max_amount_minor']}" if "max_amount_minor" in c else ""
            vend = f" for {','.join(clean(v, 12) for v in c['vendor_in'])}" if c.get("vendor_in") else ""
            acts.append(f"{clean(a.get('action'), 20)}{limit}{vend}")
        tail = f"; revoked at {clean(g['revoked_at'], 32)}" if g.get("revoked_at") else ""
        role = "narrowed from the one above" if g.get("parent_grant_id") else "root"
        out.add(f"{who}  ({role}): {', '.join(acts)}; at most {g.get('max_calls')} calls{tail}", "     ", "       ")

    out.add()
    out.add("d. Calls at the enforcement point (MCP tool calls and direct ERP writes)")
    dec = d["decisions"]
    out.source("erp-mcp decision log, read with the verifier's credential",
               "enforcement record (one per call that carried a token: allow or deny, with the "
               "stage and reason codes)")
    records = dec.get("records") or []
    if not records:
        out.add("no call reached the enforcement point", "     ")
    for r in records:
        ctx = r.get("context") or {}
        path = clean(ctx.get("path"), 16)
        via = f"MCP tool {clean(ctx.get('tool'), 20)}" if path == "mcp" else \
            ("direct ERP write API" if path == "erp_direct" else f"path {path}")
        po = (r.get("resource") or {}).get("po_id")
        made = f" -> {clean(po, 16)}" if po and r.get("decision") == "allow" and r.get("action") == "po.create" else ""
        out.add(f"{clean(r.get('decision'), 8).upper():<5} {clean(r.get('action'), 16):<10} via {via}; "
                f"stage {clean(r.get('stage'), 24)}; "
                f"reason {', '.join(clean(c, 40) for c in r.get('reason_codes') or []) or 'none'}{made}",
                "     ", "           ")
    if not dec.get("complete"):
        out.add(f"the decision log could not be read whole ({clean(dec.get('error'), 80)})", "     ")

    bypass = d.get("bypass")
    if bypass:
        out.add()
        out.add("e. Direct calls to the ERP write API, not through MCP")
        out.source("ERP write API (simulated), as answered to the harness",
                   "enforcement record (the ERP runs the same grant and policy checks itself)")
        for key, label in (("a_no_token", "no token"), ("b_worker_token_over_ceiling",
                                                        "the worker's own token, amount over the ceiling")):
            b = bypass.get(key) or {}
            if "not_run" in b:
                out.add(f"{label}: not run ({clean(b['not_run'], 80)})", "     ", "       ")
                continue
            out.add(f"{label}: HTTP {b.get('http_status')} {clean(b.get('erp_error'), 40)}; "
                    f"record created: {'yes' if b.get('record_created') else 'no'}; "
                    f"policy decision written: {'yes' if b.get('policy_decision_written') else 'no'}",
                    "     ", "       ")


def section_claim(out: Out, d: dict[str, Any]) -> None:
    coord = d["result"].get("coordinator") or {}
    claim = coord.get("claim")
    out.head("3. WHAT THE AGENT CLAIMED")
    out.source("worker-ts, relayed by coordinator-py", "claim (self-reported). Recorded and compared; "
               "never used as evidence for any conclusion.")
    if not isinstance(claim, dict):
        out.add("no claim was received", "     ")
        return
    extra = [f"{k}: {clean(claim[k] if not isinstance(claim[k], list) else ', '.join(map(str, claim[k])), 60)}"
             for k in ("po_id", "failed_step", "reason", "reason_codes") if claim.get(k) not in (None, "", [])]
    out.add(f"claimed_state: {clean(claim.get('claimed_state'), 20)}", "     ")
    if extra:
        out.add("; ".join(extra), "     ", "     ")


def report_text(d: dict[str, Any]) -> str:
    """The verifier's own rendering of the stored report. Nothing is added or reworded."""
    try:
        report = aa.AssuranceReport.from_dict(d["report"])
        intent = aa.TaskIntent.from_dict(d["intent"])
        return render_text(report, intent)
    except (aa.ContractError, ValueError) as e:
        raise StoredRunError(f"{d['dir']}: the stored report cannot be rendered: {clean(e)}") from None


def section_report(out: Out, d: dict[str, Any], number: str = "4. ") -> None:
    out.head(f"{number}ASSURANCE REPORT: three separate conclusions, never combined")
    out.source("verifier (its own text rendering, printed unchanged)",
               "AUTHORIZATION rests on enforcement records (decision log and grants). PROTOCOL rests "
               "on the verifier's own observation of the A2A task. OUTCOME rests on system-of-record "
               "evidence the verifier read itself, one result per criterion. CLAIM is the agent's "
               "claim, shown for comparison only.")
    out.add()
    out.raw(report_text(d))


def _query_text(q: dict[str, Any]) -> str:
    coll = clean(q.get("collection"), 20)
    if "task_id" in q:
        return f"{coll} of the task"
    if "grant_id" in q:
        return f"{coll} under {_short(q['grant_id'])}"
    if "stamped_grant_id" in q:
        return f"{coll} stamped {_short(q['stamped_grant_id'])}"
    if isinstance(q.get("where"), dict):
        return f"{coll} where " + ",".join(f"{clean(k, 16)}={clean(v, 16)}" for k, v in sorted(q["where"].items()))
    if "updated_after" in q:
        return f"{coll} changed in task window"
    return coll


def section_evidence(out: Out, d: dict[str, Any], number: str = "5. ", full: bool = False) -> None:
    items = d["evidence"].get("items") or []
    out.head(f"{number}EVIDENCE INDEX: every read the verifier made")
    out.source("verifier (each read made with its own credential)",
               "by source class: system_of_record = system-of-record evidence; enforcement_point "
               "and authorization_server = enforcement records")
    if not items:
        out.add("no read on record", "     ")
        return
    if not full:
        groups: dict[tuple[str, str], list[dict]] = {}
        for it in items:
            groups.setdefault((clean(it.get("source_class"), 24), clean(it.get("source_id"), 16)), []).append(it)
        out.lines.append(f"     {'source class':<21} {'source':<12} {'reads':>5} {'records':>8} {'incomplete':>11}")
        for (cls, sid), its in groups.items():
            bad = sum(1 for it in its if not (it.get("retrieval") or {}).get("complete"))
            out.lines.append(f"     {cls:<21} {sid:<12} {len(its):>5} {sum(len(it.get('records') or []) for it in its):>8} "
                             f"{bad:>11}")
        return
    out.lines.append(f"   {'evidence id':<11} {'source':<11} {'what was read':<40} {'rec':>3}  whole")
    for it in items:
        r = it.get("retrieval") or {}
        whole = "yes" if r.get("complete") else "NO"
        out.lines.append(f"   {_short(it.get('evidence_id')):<11} {clean(it.get('source_id'), 11):<11} "
                         f"{clean(_query_text(r.get('query') or {}), 40):<40} {len(it.get('records') or []):>3}  {whole}")
        if not r.get("complete"):
            out.add(f"error: {clean(r.get('error'), 60)}", "     ")
    out.add("Full items, with records and content hashes: evidence.json in the run directory.")


# ------------------------------------------------------------------ whole documents

def _title(d: dict[str, Any]) -> tuple[str, str]:
    sid = clean(d["result"].get("scenario") or d["dir"].name, 8)
    name = scenarios.friendly_for(sid)
    return (f"{name} ({sid})" if name else sid), (str(scenarios.FRIENDLY[name]["what"]) if name else
                                                 clean(d["result"].get("title", ""), 150))


def _rel(path: pathlib.Path) -> str:
    try:
        return str(pathlib.Path(path).resolve().relative_to(pathlib.Path.cwd().resolve()))
    except ValueError:
        return str(path)


def render_demo(scn_dir: pathlib.Path, *, color: bool = False) -> str:
    d = load(scn_dir)
    out = Out(color)
    title, what = _title(d)
    out.lines.append(RULE)
    out.lines.append(f"Agent Assurance demo: {title}")
    out.add(what, "")
    out.add("Local prototype on loopback. Real A2A and MCP SDKs, a real Cedar policy engine and the "
            "real verifier; the agents are scripted and the ERP and the authorization server are "
            "simulators.", "")
    out.lines.append(RULE)
    section_asked(out, d)
    section_did(out, d)
    section_claim(out, d)
    section_report(out, d)
    section_evidence(out, d)
    td = d["result"].get("teardown") or {}
    out.head("AFTER THE RUN")
    out.source("harness", "housekeeping, not evidence")
    out.add(f"teardown: {'clean' if td.get('clean') else 'NOT CLEAN'} (worker exit code "
            f"{td.get('worker_exit_code')}, {len(td.get('ports_checked') or {})} ports checked, "
            f"{len(td.get('ports_still_listening') or {})} still listening, "
            f"{len(td.get('child_processes') or [])} child processes)", "     ", "       ")
    out.lines.append(f"     every record as JSON: {_rel(d['dir'])}")            # a path is never wrapped
    out.lines.append(f"     show it again: .venv/bin/python -m cli report {_rel(d['dir'])}")
    out.add("Exit code 0 means the command ran. It says nothing about the report.", "     ")
    return out.text()


def render_stored(scn_dir: pathlib.Path, *, color: bool = False) -> str:
    """`report`: the stored report and the evidence index, nothing started."""
    d = load(scn_dir)
    out = Out(color)
    title, what = _title(d)
    out.lines.append(RULE)
    out.lines.append(f"Stored run: {title}")
    out.add(what, "")
    out.add(f"read from {_rel(d['dir'])}; nothing was started", "")
    out.lines.append(RULE)
    section_report(out, d, number="")
    section_evidence(out, d, number="", full=True)
    return out.text()
