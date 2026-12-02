"""Local command line:

    PYTHONPATH=contracts:verifier python3 -m aa_verifier verify \\
        --intent intent.json --context context.json --sources sources.json \\
        [--expected-worker worker.json] [--text] [--evidence-out FILE]

Prints the AssuranceReport as JSON (or the one-screen text with --text). Exit code 0 means a
report was produced, whatever it says; 2 means the inputs were refused. The exit code never
encodes a verdict.

sources.json may declare only `http_audit` sources, each with a base URL and the path of a file
holding the audit token, one `http_grants` grant source (the authorization server's audit
endpoint, with the verifier's client id and the path of a file holding its secret) and one
`http_decisions` decision source (the enforcement point's decision-log audit endpoint, with the
path of a file holding the verifier's bearer credential; its `pep_id` defaults to
`expected_pep_id`). It cannot carry records, grants or decisions: the context file's optional
`decisions` are the caller's view and are never used for a conclusion. Every input file is read inside size, depth and count limits; a file
that exceeds them is refused with exit code 2.

For the protocol section (AA-019, AA-020) sources.json may also declare `a2a_observer`
(`{"base_url": <worker>, "token_file": <the verifier's read-only credential on the worker>}`) and
`exchange_source` (`{"source_id", "type": "http_mcp_exchanges", "base_url": <the enforcement
point's audit listener>, "token_file"}`), and the versions to expect (`expected_a2a_version`,
default 1.0; `expected_mcp_version`, default 2026-07-28). Without them the protocol conclusion is
`not_establishable`: the context file's observations are the caller's and establish nothing.

`--expected-worker` (AA-046): a file `{"a2a_url": .., "principal_id": ..}`, the worker the REQUESTER
registered for the task together with the intent. The observer declared in sources.json is used
only if its `base_url` is that URL. It is a separate file on purpose: it belongs with the intent,
not with the verifier's configuration and not with the caller's context. Without it the protocol
conclusion is `not_establishable`."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

import aa_contracts as aa

from . import jsonlimits
from .context import VerificationContext
from .engine import M1_WRITE_ACTIONS, EngineConfig, VerificationEngine
from .a2a_observer import A2AObserver
from .http_source import HttpAuditSource, HttpDecisionSource, HttpGrantSource, HttpObservationSource
from .registry import ExpectedWorker, IntentRegistry, RegistryError
from .render import render_text

_SOURCE_KEYS = {"source_id", "type", "base_url", "token_file", "collections", "page_limit", "max_pages", "timeout_s"}
_GRANT_KEYS = {"source_id", "type", "base_url", "client_id", "secret_file", "timeout_s"}
_DECISION_KEYS = {"source_id", "type", "base_url", "token_file", "pep_id", "page_limit", "max_pages", "timeout_s"}
_OBSERVER_KEYS = {"base_url", "token_file", "timeout_s", "history_length", "max_tasks"}
_EXCHANGE_KEYS = {"source_id", "type", "base_url", "token_file", "pep_id", "page_limit", "max_pages", "timeout_s"}
_TOP_KEYS = {"sources", "write_actions", "fetch_timeout_s", "grant_source", "decision_source", "expected_pep_id",
             "expected_policy_sha256", "max_grant_tree", "a2a_observer", "exchange_source", "expected_a2a_version",
             "expected_mcp_version", "authz_counts_calls", "authz_clock_tolerance_s", "pep_clock_tolerance_s"}
MAX_INPUT_BYTES = 16_000_000


class InputError(Exception):
    pass


def _load(path: str, what: str) -> Any:
    try:
        file = pathlib.Path(path)
        if file.stat().st_size > MAX_INPUT_BYTES:
            raise InputError(f"{what}: file larger than {MAX_INPUT_BYTES} bytes")
        return jsonlimits.parse(file.read_bytes(), max_bytes=MAX_INPUT_BYTES)
    except OSError as exc:
        raise InputError(f"{what}: cannot read file ({type(exc).__name__})") from None
    except jsonlimits.LimitError as exc:
        raise InputError(f"{what}: {exc}") from None
    except aa.ContractError as exc:
        raise InputError(f"{what}: {exc}") from None


def _secret(base_dir: pathlib.Path, name: str, where: str) -> str:
    path = pathlib.Path(name)
    if not path.is_absolute():
        path = base_dir / path
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"{where}: cannot read the credential file ({type(exc).__name__})") from None


def load_grant_source(g: Any, base_dir: pathlib.Path) -> HttpGrantSource:
    if not isinstance(g, dict) or g.get("type") != "http_grants":
        raise InputError('grant_source: expected an object of type "http_grants"')
    unknown = sorted(set(g) - _GRANT_KEYS)
    if unknown:
        raise InputError(f"grant_source: unknown field(s) {', '.join(unknown)}")
    for key in ("source_id", "base_url", "client_id", "secret_file"):
        if not isinstance(g.get(key), str) or not g[key]:
            raise InputError(f"grant_source: {key} must be a non-empty string")
    kw = {"timeout_s": g["timeout_s"]} if "timeout_s" in g else {}
    try:
        return HttpGrantSource(g["source_id"], g["base_url"], g["client_id"],
                               _secret(base_dir, g["secret_file"], "grant_source"), **kw)
    except (ValueError, TypeError, AttributeError) as exc:
        raise InputError(f"grant_source: {exc}") from None


def load_decision_source(d: Any, base_dir: pathlib.Path, expected_pep_id: Any) -> HttpDecisionSource:
    if not isinstance(d, dict) or d.get("type") != "http_decisions":
        raise InputError('decision_source: expected an object of type "http_decisions"')
    unknown = sorted(set(d) - _DECISION_KEYS)
    if unknown:
        raise InputError(f"decision_source: unknown field(s) {', '.join(unknown)}")
    for key in ("source_id", "base_url", "token_file"):
        if not isinstance(d.get(key), str) or not d[key]:
            raise InputError(f"decision_source: {key} must be a non-empty string")
    pep_id = d.get("pep_id", expected_pep_id)
    if not isinstance(pep_id, str) or not pep_id:
        raise InputError("decision_source: pep_id (or the top-level expected_pep_id) must be a non-empty string")
    kw = {k: d[k] for k in ("page_limit", "max_pages", "timeout_s") if k in d}
    try:
        return HttpDecisionSource(d["source_id"], d["base_url"], _secret(base_dir, d["token_file"], "decision_source"),
                                  pep_id=pep_id, **kw)
    except (ValueError, TypeError, AttributeError) as exc:
        raise InputError(f"decision_source: {exc}") from None


def load_observer(o: Any, base_dir: pathlib.Path, expected_version: str | None) -> A2AObserver:
    if not isinstance(o, dict):
        raise InputError("a2a_observer: expected an object")
    unknown = sorted(set(o) - _OBSERVER_KEYS)
    if unknown:
        raise InputError(f"a2a_observer: unknown field(s) {', '.join(unknown)}")
    for key in ("base_url", "token_file"):
        if not isinstance(o.get(key), str) or not o[key]:
            raise InputError(f"a2a_observer: {key} must be a non-empty string")
    kw = {k: o[k] for k in ("timeout_s", "history_length", "max_tasks") if k in o}
    if expected_version is not None:
        kw["expected_version"] = expected_version
    try:
        return A2AObserver(o["base_url"], _secret(base_dir, o["token_file"], "a2a_observer"), **kw)
    except (ValueError, TypeError, AttributeError) as exc:
        raise InputError(f"a2a_observer: {exc}") from None


def load_exchange_source(d: Any, base_dir: pathlib.Path, expected_pep_id: Any) -> HttpObservationSource:
    if not isinstance(d, dict) or d.get("type") != "http_mcp_exchanges":
        raise InputError('exchange_source: expected an object of type "http_mcp_exchanges"')
    unknown = sorted(set(d) - _EXCHANGE_KEYS)
    if unknown:
        raise InputError(f"exchange_source: unknown field(s) {', '.join(unknown)}")
    for key in ("source_id", "base_url", "token_file"):
        if not isinstance(d.get(key), str) or not d[key]:
            raise InputError(f"exchange_source: {key} must be a non-empty string")
    pep_id = d.get("pep_id", expected_pep_id)
    if not isinstance(pep_id, str) or not pep_id:
        raise InputError("exchange_source: pep_id (or the top-level expected_pep_id) must be a non-empty string")
    kw = {k: d[k] for k in ("page_limit", "max_pages", "timeout_s") if k in d}
    try:
        return HttpObservationSource(d["source_id"], d["base_url"], _secret(base_dir, d["token_file"], "exchange_source"),
                                     pep_id=pep_id, **kw)
    except (ValueError, TypeError, AttributeError) as exc:
        raise InputError(f"exchange_source: {exc}") from None


def load_protocol_sources(data: Any, base_dir: pathlib.Path) -> tuple[A2AObserver | None, HttpObservationSource | None]:
    """The A2A observer and the exchange source a sources file declares, if any (AA-019, AA-020)."""
    if not isinstance(data, dict):
        return None, None
    version = data.get("expected_a2a_version")
    observer = load_observer(data["a2a_observer"], base_dir, version if isinstance(version, str) else None) \
        if "a2a_observer" in data else None
    exchanges = load_exchange_source(data["exchange_source"], base_dir, data.get("expected_pep_id")) \
        if "exchange_source" in data else None
    return observer, exchanges


def load_sources(data: Any, base_dir: pathlib.Path
                 ) -> tuple[list[HttpAuditSource], EngineConfig, HttpGrantSource | None, HttpDecisionSource | None]:
    if not isinstance(data, dict) or set(data) - _TOP_KEYS or not isinstance(data.get("sources"), list):
        raise InputError('sources: expected {"sources": [...], "grant_source"?: {...}, "decision_source"?: {...}, '
                         '"max_grant_tree"?: n, "expected_pep_id"?: "..", '
                         '"expected_policy_sha256"?: "..", "write_actions"?: [...], "fetch_timeout_s"?: n}')
    if not data["sources"]:
        raise InputError("sources: at least one source is required")
    out = []
    for i, s in enumerate(data["sources"]):
        if not isinstance(s, dict):
            raise InputError(f"sources[{i}]: expected an object")
        if s.get("type") != "http_audit":
            raise InputError(f"sources[{i}]: only type \"http_audit\" is accepted")
        unknown = sorted(set(s) - _SOURCE_KEYS)
        if unknown:
            raise InputError(f"sources[{i}]: unknown field(s) {', '.join(unknown)}")
        for key in ("source_id", "base_url", "token_file"):
            if not isinstance(s.get(key), str) or not s[key]:
                raise InputError(f"sources[{i}]: {key} must be a non-empty string")
        token = _secret(base_dir, s["token_file"], f"sources[{i}]")
        kw = {k: s[k] for k in ("collections", "page_limit", "max_pages", "timeout_s") if k in s}
        try:
            out.append(HttpAuditSource(s["source_id"], s["base_url"], token, **kw))
        except (ValueError, TypeError, AttributeError) as exc:
            raise InputError(f"sources[{i}]: {exc}") from None
    actions = data.get("write_actions")
    if actions is not None and (not isinstance(actions, list) or not actions
                                or not all(isinstance(a, str) and a for a in actions)):
        raise InputError("sources: write_actions must be a non-empty array of strings")
    timeout = data.get("fetch_timeout_s", 30.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise InputError("sources: fetch_timeout_s must be a positive number")
    for key in ("expected_pep_id", "expected_policy_sha256", "expected_a2a_version", "expected_mcp_version"):
        if key in data and (not isinstance(data[key], str) or not data[key]):
            raise InputError(f"sources: {key} must be a non-empty string")
    grant_source = load_grant_source(data["grant_source"], base_dir) if "grant_source" in data else None
    decision_source = load_decision_source(data["decision_source"], base_dir, data.get("expected_pep_id")) \
        if "decision_source" in data else None
    extra = {k: data[k] for k in ("max_grant_tree", "expected_a2a_version", "expected_mcp_version",
                                  "authz_counts_calls", "authz_clock_tolerance_s", "pep_clock_tolerance_s") if k in data}
    try:
        config = EngineConfig(fetch_timeout_s=float(timeout),
                              write_actions=frozenset(actions) if actions is not None else M1_WRITE_ACTIONS,
                              expected_pep_id=data.get("expected_pep_id"),
                              expected_policy_sha256=data.get("expected_policy_sha256"), **extra)
    except ValueError as exc:
        raise InputError(f"sources: {exc}") from None
    return out, config, grant_source, decision_source


def _verify(args: argparse.Namespace) -> int:
    try:
        intent = aa.TaskIntent.from_dict(_load(args.intent, "intent"))
        context = VerificationContext.from_dict(_load(args.context, "context"))
        declared, base_dir = _load(args.sources, "sources"), pathlib.Path(args.sources).resolve().parent
        sources, config, grant_source, decision_source = load_sources(declared, base_dir)
        observer, exchange_source = load_protocol_sources(declared, base_dir)
        if context.task_id != intent.task_id:
            raise InputError("context: task_id differs from the intent's task_id")
        registry = IntentRegistry()
        worker = ExpectedWorker.from_dict(_load(args.expected_worker, "expected worker")) \
            if args.expected_worker else None
        registry.register(intent, worker)
        engine = VerificationEngine(registry, sources, grant_source=grant_source,
                                    decision_sources=[] if decision_source is None else [decision_source],
                                    config=config, a2a_observer=observer, exchange_source=exchange_source)
    except (InputError, RegistryError, ValueError) as exc:
        print(f"aa_verifier: input refused: {str(exc)[:500]}", file=sys.stderr)
        return 2
    except (RecursionError, MemoryError) as exc:      # belt and braces: the limits above should prevent this
        print(f"aa_verifier: input refused: {type(exc).__name__} while reading the inputs", file=sys.stderr)
        return 2
    result = engine.verify(context)
    if args.evidence_out:
        payload = {"evidence": [{"item": e.to_dict(), **result.evidence_meta[e.evidence_id]} for e in result.evidence]}
        pathlib.Path(args.evidence_out).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    if args.text:
        sys.stdout.write(render_text(result.report, intent))
    else:
        sys.stdout.write(json.dumps(result.report.to_dict(), indent=2, sort_keys=True) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m aa_verifier", description="Agent Assurance verifier")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="evaluate a registered intent and print the report")
    v.add_argument("--intent", required=True, help="TaskIntent JSON, as registered by the requester")
    v.add_argument("--context", required=True, help="the task window and what the caller says it saw (never evidence)")
    v.add_argument("--sources", required=True, help="http_audit sources, the http_grants grant source, the "
                                                    "http_decisions decision source, the expected enforcement point, "
                                                    "the A2A observer and the MCP exchange source")
    v.add_argument("--expected-worker", help='{"a2a_url", "principal_id"}: the worker the requester registered for '
                                             'the task, with the intent')
    v.add_argument("--text", action="store_true", help="print the one-screen text instead of JSON")
    v.add_argument("--evidence-out", help="also write the collected EvidenceItems to this file")
    args = parser.parse_args(argv)
    return _verify(args)
