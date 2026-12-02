"""The verifier's own look at the A2A exchange (AA-019).

`A2AObserver` talks to the worker with the verifier's own read-only credential and turns what it
sees into `ExecutionObservation` records of source class `observed_by_verifier`. It never sends
a message and never cancels: one GET for the Agent Card, one GET for the lookup, and JSON-RPC
`GetTask` calls. Nothing is imported from `agents/`, and no A2A SDK is used.

Why plain HTTP and not `a2a-sdk`. (1) The observer has to record what was on the wire: the HTTP
status, the JSON-RPC error code, the answer to a request made with a deliberately wrong
`A2A-Version`. The SDK client sets the version header itself and returns typed objects or raises;
the facts to be recorded are behind it. (2) Every other HTTP read of the verifier goes through
one hardened path (`http_source.request_json`: no proxy, no redirect, loopback by default, a
timeout, a size limit, a depth and count limit before the body is used); the SDK brings its own
HTTP client, to which none of that applies. (3) The verifier has no dependency besides
`aa_contracts`; `a2a-sdk` would add `httpx`, `pydantic` and `protobuf` to the one component whose
independence is the product. The price: the JSON shapes below are written from the A2A 1.0
JSON-RPC binding as captured from `@a2a-js/sdk` 1.3.0 (docs/integration/AA-004-compatibility.md
and the worker's own answers), not generated from the proto.

What is asked, in this order:

  1. `GET {base}/.well-known/agent-card.json` (no credential: the card is public).
  2. JSON-RPC `GetTask` for a task id that does not exist, with `A2A-Version: 0.3`. A conforming
     server refuses the version (error -32009) before it looks at the request. Harmless: it reads.
  3. `GET {base}/observer/tasks?task_id=<assurance task id>`: the worker's lookup from the
     assurance task id (which the verifier holds from the requester's intent) to its A2A task
     ids and their state history. This is how the verifier finds the task without asking the
     coordinator. It is not part of A2A (see agents/README.md).
  4. JSON-RPC `GetTask` with `A2A-Version: 1.0` and `historyLength` for each task found.

Observations (`data.probe` says which; every one has `ok` and, if not ok, `error`):

  kind a2a_agent_card  probe agent_card      http_status, url, protocol_binding, protocol_version, interface_url,
                                             interface_url_consistent, jsonrpc_interfaces, jsonrpc_versions,
                                             jsonrpc_urls_consistent, security_schemes, bearer_declared
  kind a2a_agent_card  probe wrong_version   version_sent, http_status, jsonrpc_error_code, refused
  kind a2a_task_state  probe task_lookup     http_status, matches, a2a_task_ids, evicted (what the worker says it
                                             held for this task id and dropped: reason and time)
  kind a2a_task_state  probe get_task        a2a_task_id, found, http_status, jsonrpc_error_code, a2a_version, state,
                                             status_timestamp, history_messages, artifacts, state_history,
                                             delegation_parts, delegation_task_id, delegation_grant_id (the ids
                                             named by the `aa.delegation.v1` data part in the task's message
                                             history; never its parameters)
  kind agent_claim     probe claim_artifact  a2a_task_id, claim_artifacts, well_formed, problem, names_this_task,
                                             claimed_state, claim_task_id, po_id

Every network error, refusal and malformed answer is an observation with `ok: false`; `observe`
does not raise. The credential is never in an observation, and neither is free text the worker
sent (identifiers and state names are kept, cut to a fixed length).

Residual trust. The worker is the party being checked. The card, the task, its state history
and its claim are the worker's own account, relayed through a connection the verifier opened
with its own credential. They establish what the worker says over A2A and whether that is well
formed, not that it is true.
"""
from __future__ import annotations

import json
import secrets
from typing import Any, Callable, Iterable
from urllib.parse import urlencode, urlsplit

import aa_contracts as aa

from . import jsonlimits
from .http_source import _base_url, _opener, request_json
from .registry import normal_a2a_url

CARD_PATH = "/.well-known/agent-card.json"
LOOKUP_PATH = "/observer/tasks"
BINDING = "JSONRPC"
CLAIM_KIND = "aa.claim.v1"
DELEGATION_KIND = "aa.delegation.v1"            # 01-interfaces.md section 3
CLAIM_STATES = ("completed", "failed")          # 01-interfaces.md section 3
VERSION_NOT_SUPPORTED = -32009                  # captured from both SDKs (AA-004 section 4.1)
MAX_TEXT = 200
MAX_HISTORY = 64

OK = aa.ObservationKind


def _short(value: Any, limit: int = MAX_TEXT) -> str | None:
    """An identifier-like string the worker sent, cut; None for anything else."""
    return value[:limit] if isinstance(value, str) else None


class A2AObserver:
    def __init__(self, base_url: str, token: str, *, expected_version: str = "1.0", refused_version: str = "0.3",
                 timeout_s: float = 5.0, max_response_bytes: int = 1_000_000,
                 max_json_depth: int = jsonlimits.DEFAULT_MAX_DEPTH, max_json_nodes: int = jsonlimits.DEFAULT_MAX_NODES,
                 history_length: int = 20, max_tasks: int = 5, allow_non_loopback: bool = False) -> None:
        if not isinstance(token, str) or not token.strip() or any(c in token for c in "\r\n"):
            raise ValueError("the observer credential is required")
        self._base = _base_url(base_url, allow_non_loopback)
        for name, value in (("expected_version", expected_version), ("refused_version", refused_version)):
            if not isinstance(value, str) or not value or any(c in value for c in "\r\n"):
                raise ValueError(f"{name} must be a non-empty string")
        if expected_version == refused_version:
            raise ValueError("refused_version must differ from expected_version")
        for n in (max_response_bytes, max_json_depth, max_json_nodes, max_tasks):
            if type(n) is not int or n < 1:
                raise ValueError("size, depth, count and task limits must be positive integers")
        if type(history_length) is not int or history_length < 0:
            raise ValueError("history_length must be a non-negative integer")
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise ValueError("timeout_s must be a positive number")
        self.expected_version, self._refused = expected_version, refused_version
        self._auth = f"Bearer {token.strip()}"
        self._timeout_s, self._max_bytes = float(timeout_s), max_response_bytes
        self._max_depth, self._max_nodes = max_json_depth, max_json_nodes
        self._history_length, self._max_tasks = history_length, max_tasks
        self._opener = _opener()

    def __repr__(self) -> str:
        return f"A2AObserver({self._base!r})"

    @property
    def base_url(self) -> str:
        """The one server this observer talks to, in the registry's normal form (AA-051, R5-05). The
        engine runs it only for a task whose requester registered this URL as the task's worker
        (AA-046)."""
        return normal_a2a_url(self._base)

    # ------------------------------------------------------------------ transport
    def _request(self, method: str, path: str, *, version: str, auth: bool, body: Any = None
                 ) -> tuple[int | None, Any, str | None]:
        headers = {"Accept": "application/json", "A2A-Version": version}
        if auth:
            headers["Authorization"] = self._auth
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        return request_json(self._opener, method, self._base + path, headers, data, timeout_s=self._timeout_s,
                            max_bytes=self._max_bytes, max_depth=self._max_depth, max_nodes=self._max_nodes)

    def _rpc(self, a2a_task_id: str, version: str) -> tuple[int | None, Any, str | None]:
        params: dict[str, Any] = {"id": a2a_task_id, "historyLength": self._history_length}
        status, body, error = self._request("POST", "/", version=version, auth=True,
                                            body={"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": params})
        if error is None and not isinstance(body, dict):
            error = "answer is not a JSON-RPC response object"
        return status, body, error

    # ------------------------------------------------------------------ the observation
    def observe(self, task_id: str) -> tuple[aa.ExecutionObservation, ...]:
        out: list[aa.ExecutionObservation] = []

        def add(kind: OK, data: dict[str, Any]) -> None:
            out.append(aa.ExecutionObservation(observation_id=aa.new_id("obs"), task_id=task_id, at=aa.utc_now(),
                                               kind=kind, source_class=aa.ObservationSourceClass.OBSERVED_BY_VERIFIER,
                                               data=data))
        try:
            add(OK.A2A_AGENT_CARD, self._card())
            add(OK.A2A_AGENT_CARD, self._wrong_version())
            lookup, records = self._lookup(task_id)
            add(OK.A2A_TASK_STATE, lookup)
            for rec in records:
                task, claim = self._task(task_id, rec)
                add(OK.A2A_TASK_STATE, task)
                if claim is not None:
                    add(OK.AGENT_CLAIM, claim)
        except Exception as exc:                        # noqa: BLE001  the observer must not raise
            add(OK.A2A_TASK_STATE, {"probe": "observer_error", "ok": False,
                                    "error": f"unexpected {type(exc).__name__} inside the observer"})
        return tuple(out)

    def _card(self) -> dict[str, Any]:
        data: dict[str, Any] = {"probe": "agent_card", "ok": False, "url": self._base + CARD_PATH,
                                "a2a_version_sent": self.expected_version}
        status, body, error = self._request("GET", CARD_PATH, version=self.expected_version, auth=False)
        data["http_status"] = status
        if error is None and not isinstance(body, dict):
            error = "the card is not a JSON object"
        if error is not None:
            data["error"] = error
            return data
        interfaces = body.get("supportedInterfaces")
        interfaces = [i for i in interfaces if isinstance(i, dict)] if isinstance(interfaces, list) else []
        jsonrpc = [i for i in interfaces if i.get("protocolBinding") == BINDING]
        iface = jsonrpc[0] if jsonrpc else None
        schemes = body.get("securitySchemes") if isinstance(body.get("securitySchemes"), dict) else {}
        names: dict[str, str | None] = {}
        for name, scheme in list(schemes.items())[:8]:
            kinds = [k for k in scheme if isinstance(k, str)] if isinstance(scheme, dict) else []
            names[name[:64]] = kinds[0][:64] if len(kinds) == 1 else None
        http_auth = [s.get("httpAuthSecurityScheme") for s in schemes.values() if isinstance(s, dict)]
        data.update(
            ok=True, interfaces=len(interfaces),
            protocol_binding=_short(iface.get("protocolBinding"), 32) if iface else None,
            protocol_version=_short(iface.get("protocolVersion"), 32) if iface else None,
            interface_url=_short(iface.get("url")) if iface else None,
            interface_url_consistent=bool(iface) and _same_origin(iface.get("url"), self._base),
            # R4-07: every JSONRPC interface the card lists, not only the first
            jsonrpc_interfaces=len(jsonrpc),
            jsonrpc_versions=[_short(i.get("protocolVersion"), 32) for i in jsonrpc[:8]],
            jsonrpc_urls_consistent=bool(jsonrpc) and all(_same_origin(i.get("url"), self._base) for i in jsonrpc),
            jsonrpc_urls=[_short(i.get("url")) for i in jsonrpc[:8]],
            security_schemes=names,
            bearer_declared=any(isinstance(h, dict) and isinstance(h.get("scheme"), str)
                                and h["scheme"].lower() == "bearer" for h in http_auth))
        return data

    def _wrong_version(self) -> dict[str, Any]:
        data: dict[str, Any] = {"probe": "wrong_version", "ok": False, "version_sent": self._refused,
                                "rpc_method": "GetTask"}
        # a task id nobody has: if the worker ignored the version, the call would still change nothing
        status, body, error = self._rpc("aa-observer-version-probe-" + secrets.token_hex(8), self._refused)
        data["http_status"] = status
        if error is not None:
            data["error"] = error
            return data
        err = body.get("error")
        code = err.get("code") if isinstance(err, dict) and type(err.get("code")) is int else None
        data.update(ok=True, jsonrpc_error_code=code,
                    refused="result" not in body and code == VERSION_NOT_SUPPORTED)
        return data

    def _lookup(self, task_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        data: dict[str, Any] = {"probe": "task_lookup", "ok": False, "via": LOOKUP_PATH}
        status, body, error = self._request("GET", LOOKUP_PATH + "?" + urlencode({"task_id": task_id}),
                                            version=self.expected_version, auth=True)
        data["http_status"] = status
        records: list[dict[str, Any]] = []
        if error is None:
            error = self._lookup_problem(body, task_id)
        if error is not None:
            data["error"] = error
            return data, []
        for rec in body["records"]:
            hist = rec.get("state_history")
            records.append({"a2a_task_id": rec["a2a_task_id"],
                            "state_history": None if hist is None else
                            [{"state": h["state"][:64], "at": h["at"][:64]} for h in hist]})
        evicted = body.get("evicted") if isinstance(body.get("evicted"), list) else []
        data.update(ok=True, matches=len(records), a2a_task_ids=[r["a2a_task_id"] for r in records],
                    evicted=[{"reason": _short(e.get("reason"), 40), "evicted_at": _short(e.get("evicted_at"), 64)}
                             for e in evicted[:self._max_tasks] if isinstance(e, dict)])
        return data, records

    def _lookup_problem(self, body: Any, task_id: str) -> str | None:
        if not isinstance(body, dict) or not isinstance(body.get("records"), list):
            return "wrong shape: the lookup answer has no records array"
        if body.get("complete") is not True:
            return "the lookup answer is not complete"
        if len(body["records"]) > self._max_tasks:
            return f"the lookup names more than {self._max_tasks} A2A tasks for this task id"
        seen: set[str] = set()
        for i, rec in enumerate(body["records"]):
            if not isinstance(rec, dict):
                return f"wrong shape: record {i + 1} is not an object"
            if rec.get("task_id") != task_id:
                return f"record {i + 1} does not match the requested task_id"
            a2a_id = rec.get("a2a_task_id")
            if not isinstance(a2a_id, str) or not a2a_id or len(a2a_id) > MAX_TEXT or a2a_id in seen:
                return f"wrong shape: record {i + 1} has no usable a2a_task_id"
            seen.add(a2a_id)
            hist = rec.get("state_history")
            if hist is not None and (not isinstance(hist, list) or len(hist) > MAX_HISTORY or not all(
                    isinstance(h, dict) and isinstance(h.get("state"), str) and isinstance(h.get("at"), str)
                    for h in hist)):
                return f"wrong shape: record {i + 1} has an unusable state_history"
        return None

    def _task(self, task_id: str, rec: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        a2a_id = rec["a2a_task_id"]
        data: dict[str, Any] = {"probe": "get_task", "ok": False, "found": False, "a2a_task_id": a2a_id,
                                "a2a_version": self.expected_version, "rpc_method": "GetTask",
                                "history_length_asked": self._history_length, "state_history": rec["state_history"]}
        status, body, error = self._rpc(a2a_id, self.expected_version)
        data["http_status"] = status
        if error is not None:
            data["error"] = error
            return data, None
        if "result" not in body:
            err = body.get("error")
            data.update(ok=True, jsonrpc_error_code=err.get("code") if isinstance(err, dict)
                        and type(err.get("code")) is int else None)
            return data, None
        result = body["result"]
        task = result.get("task") if isinstance(result, dict) and isinstance(result.get("task"), dict) else result
        status_obj = task.get("status") if isinstance(task, dict) else None
        if not isinstance(task, dict) or not isinstance(status_obj, dict) or task.get("id") != a2a_id:
            data["error"] = "wrong shape: the result is not the A2A task that was asked for"
            return data, None
        artifacts = task.get("artifacts") if isinstance(task.get("artifacts"), list) else []
        history = task.get("history") if isinstance(task.get("history"), list) else []
        delegations = []
        for message in history[:MAX_HISTORY]:
            parts = message.get("parts") if isinstance(message, dict) and isinstance(message.get("parts"), list) else []
            for part in parts[:MAX_HISTORY]:
                payload = part.get("data") if isinstance(part, dict) else None
                if isinstance(payload, dict) and payload.get("kind") == DELEGATION_KIND:
                    delegations.append(payload)
        named = delegations[0] if len(delegations) == 1 else {}
        data.update(ok=True, found=True, state=_short(status_obj.get("state"), 64),
                    status_timestamp=_short(status_obj.get("timestamp"), 64),
                    context_id=_short(task.get("contextId")), history_messages=len(history), artifacts=len(artifacts),
                    delegation_parts=len(delegations), delegation_task_id=_short(named.get("task_id")),
                    delegation_grant_id=_short(named.get("grant_id")))
        return data, self._claim(task_id, a2a_id, artifacts)

    @staticmethod
    def _claim(task_id: str, a2a_id: str, artifacts: list) -> dict[str, Any]:
        claims = []
        for art in artifacts:
            parts = art.get("parts") if isinstance(art, dict) and isinstance(art.get("parts"), list) else []
            for part in parts:
                payload = part.get("data") if isinstance(part, dict) else None
                if isinstance(payload, dict) and payload.get("kind") == CLAIM_KIND:
                    claims.append(payload)
        data: dict[str, Any] = {"probe": "claim_artifact", "ok": True, "a2a_task_id": a2a_id,
                                "claim_artifacts": len(claims), "well_formed": False, "names_this_task": False,
                                "claimed_state": None, "claim_task_id": None, "po_id": None}
        if len(claims) != 1:
            data["problem"] = (f"no artifact carries a data part of kind {CLAIM_KIND}" if not claims
                               else f"{len(claims)} data parts of kind {CLAIM_KIND}; the interface has one")
            return data
        claim = claims[0]
        state, named = claim.get("claimed_state"), claim.get("task_id")
        data.update(claimed_state=_short(state), claim_task_id=_short(named), po_id=_short(claim.get("po_id")),
                    names_this_task=named == task_id)
        if not isinstance(named, str) or not named:
            data["problem"] = "the claim names no task"
        elif named != task_id:
            data["problem"] = "the claim names another task"
        elif state not in CLAIM_STATES:
            data["problem"] = "claimed_state is not one of " + ", ".join(CLAIM_STATES)
        else:
            data["well_formed"] = True
        return data


def _same_origin(url: Any, base: str) -> bool:
    """Scheme, host and port of both, in the registry's normal form (AA-051): one rule everywhere."""
    try:
        a, b = urlsplit(normal_a2a_url(url)), urlsplit(normal_a2a_url(base))
        return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)
    except (ValueError, AttributeError, TypeError):
        return False


class FakeA2AObserver:
    """For tests: `observations` is a list of ExecutionObservation records, or a callable
    `task_id -> list`. Whatever it returns goes through the same checks as the real observer's."""

    def __init__(self, observations: Iterable[Any] | Callable[[str], Iterable[Any]],
                 base_url: str = "http://127.0.0.1:1") -> None:
        self._observations = observations
        self.base_url = base_url

    def observe(self, task_id: str) -> Any:
        got = self._observations(task_id) if callable(self._observations) else self._observations
        return tuple(got)
