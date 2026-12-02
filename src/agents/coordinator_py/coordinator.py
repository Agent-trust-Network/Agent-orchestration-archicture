"""Coordinator agent (AA-006): an A2A 1.0 client on the official Python SDK (`a2a-sdk`).

Scripted, no LLM. `Coordinator.delegate()`:

1. asks the authorization server for a child grant for the worker, narrowed from the grant the
   coordinator holds (`POST /grants` with `parent_grant_id`, HTTP Basic);
2. fetches the worker's Agent Card;
3. sends one A2A message with one data part `{"kind": "aa.delegation.v1", task_id, grant_id,
   parameters}`: a grant reference, never a credential;
4. follows the A2A task by streaming, falling back to polling `GetTask`;
5. applies a deadline and sends `CancelTask` when it passes;
6. returns the final A2A task state, the worker's claim, and every observation it made.

How the verifier gets the A2A observations (decision for M1, a deviation from interfaces section 4,
which says "GetTask on the coordinator"): the coordinator is an A2A client only. It records what it
saw as `ExecutionObservation` records (`aa_contracts`), source class `self_reported`, and exposes
them through `Coordinator.observations(task_id)` and a JSON file per task in `observations_dir`.

Limits: the bearer token for the worker is a static shared token (the authorization server
interface has no client tokens for A2A). All addresses are expected to be loopback.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import re
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

import aa_contracts as aa
import httpx
from a2a.client import ClientConfig
from a2a.client.card_resolver import A2ACardResolver
from a2a.client.client_factory import ClientFactory
from a2a.helpers import new_data_part, new_message
from a2a.types import CancelTaskRequest, GetTaskRequest, Role, SendMessageRequest
from a2a.utils.errors import VersionNotSupportedError
from google.protobuf.json_format import MessageToDict

DELEGATION_KIND = "aa.delegation.v1"
CLAIM_KIND = "aa.claim.v1"
BINDING = "JSONRPC"

SUBMITTED, WORKING = "TASK_STATE_SUBMITTED", "TASK_STATE_WORKING"
INPUT_REQUIRED, AUTH_REQUIRED = "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_AUTH_REQUIRED"
COMPLETED, FAILED = "TASK_STATE_COMPLETED", "TASK_STATE_FAILED"
CANCELED, REJECTED = "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"
TERMINAL_STATES = frozenset({COMPLETED, FAILED, CANCELED, REJECTED})
UNKNOWN = "UNKNOWN"   # the coordinator could not learn a terminal state (for example the worker died)

_ACTIVE = (WORKING, INPUT_REQUIRED, AUTH_REQUIRED)
_NEXT: dict[str, frozenset[str]] = {
    SUBMITTED: frozenset({SUBMITTED, *_ACTIVE, *TERMINAL_STATES}),
    **{s: frozenset({*_ACTIVE, *TERMINAL_STATES}) for s in _ACTIVE},
}

# Fault flags for the adversarial harness. Off unless named.
LEGAL_FAULTS = frozenset({
    "alter-task",    # delegates different parameters than it was given
    "widen-grant",   # asks for a wider child grant than its parent; the authorization server must refuse
})


def is_legal_state_sequence(states: list[str]) -> bool:
    """True when `states` is a possible A2A task history: known states only, nothing after a
    terminal state, never back to submitted. A sequence may start anywhere (a poll can miss the
    early states) and may repeat an active state."""
    for i, s in enumerate(states):
        if s not in _NEXT and s not in TERMINAL_STATES:
            return False
        if i and s not in _NEXT.get(states[i - 1], frozenset()):
            return False
    return True


def same_origin(a: str, b: str) -> bool:
    """Scheme, host and port all equal. Used so the bearer token is only ever sent to the worker."""
    try:
        ua, ub = urlsplit(a), urlsplit(b)
        return ((ua.scheme, ua.hostname, ua.port) == (ub.scheme, ub.hostname, ub.port)
                and ua.username is None and ub.username is None and bool(ua.hostname))
    except ValueError:
        return False


@dataclass(frozen=True)
class CoordinatorConfig:
    authz_url: str
    client_id: str
    client_secret: str = field(repr=False)
    worker_url: str = ""
    worker_token: str = field(default="", repr=False)   # static bearer token for the worker (M1 limit)
    worker_principal: str = "worker-ts"                 # `delegate` of the child grant
    audience: str = "erp-mcp"
    deadline_s: float = 30.0                            # whole delegation, from send to terminal state
    poll_interval_s: float = 0.25
    streaming: bool = True                              # False: SendMessage(return_immediately) then GetTask polling
    observations_dir: str | None = None
    faults: tuple[str, ...] = ()


@dataclass
class DelegationResult:
    task_id: str
    ok: bool = False                      # True only for A2A completed plus a matching "completed" claim
    final_state: str | None = None        # A2A TaskState name, "UNKNOWN", or None when no task was created
    error: str | None = None              # machine-readable; None when ok
    detail: str | None = None
    claim: dict[str, Any] | None = None   # the worker's aa.claim.v1, numbers normalised. A claim, not evidence
    grant_id: str | None = None           # the child grant minted for the worker
    a2a_task_id: str | None = None
    states: list[str] = field(default_factory=list)                    # every state seen, in order, de-duplicated
    cancel_sent: bool = False
    observations: list[dict[str, Any]] = field(default_factory=list)   # ExecutionObservation dicts, in order
    wire: list[dict[str, Any]] = field(default_factory=list)           # each HTTP request sent to the worker
    observations_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Coordinator:
    def __init__(self, config: CoordinatorConfig) -> None:
        unknown = set(config.faults) - LEGAL_FAULTS
        if unknown:
            raise ValueError(f"unknown fault(s) {sorted(unknown)}; known: {sorted(LEGAL_FAULTS)}")
        for name in ("authz_url", "client_id", "client_secret", "worker_url", "worker_token"):
            if not getattr(config, name):
                raise ValueError(f"{name} is required")
        self.config = config
        self._memory: dict[str, list[dict[str, Any]]] = {}

    # ------------------------------------------------------------------ observations (verifier access)

    def _path(self, task_id: str) -> str | None:
        if not self.config.observations_dir:
            return None
        safe = task_id if re.fullmatch(r"[A-Za-z0-9._-]{1,120}", task_id) and not task_id.startswith(".") \
            else "sha256-" + hashlib.sha256(task_id.encode()).hexdigest()
        return os.path.join(self.config.observations_dir, safe + ".observations.json")

    def observations(self, task_id: str) -> list[dict[str, Any]]:
        """Every `ExecutionObservation` recorded for `task_id`, oldest first, across retries.
        Read from the JSON file when `observations_dir` is set, otherwise from this object's memory."""
        path = self._path(task_id)
        if path and os.path.exists(path):
            with open(path, "rb") as f:
                return list(aa.parse_json(f.read())["records"])
        return list(self._memory.get(task_id, []))

    def _persist(self, task_id: str, new: list[dict[str, Any]]) -> str | None:
        records = self.observations(task_id) + new
        self._memory[task_id] = records
        path = self._path(task_id)
        if path:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            doc = {"task_id": task_id, "source": f"coordinator:{self.config.client_id}", "records": records,
                   "complete": True, "as_of": aa.utc_now()}
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=1, sort_keys=True)
            os.replace(tmp, path)   # readers never see a half-written file
        return path

    # ------------------------------------------------------------------ delegate

    def delegate_sync(self, parameters: dict[str, Any], parent_grant_id: str, **kw: Any) -> DelegationResult:
        return asyncio.run(self.delegate(parameters, parent_grant_id, **kw))

    async def delegate(self, parameters: dict[str, Any], parent_grant_id: str, *, task_id: str,
                       permitted_actions: list[dict[str, Any]], ttl_s: int = 120, max_calls: int | None = None,
                       requires_approval: bool | None = None) -> DelegationResult:
        """Delegate `parameters` (the purchase order to raise) for `task_id` to the worker.

        `permitted_actions`, `max_calls` and `ttl_s` describe the child grant to ask for; they must
        be no wider than the parent grant `parent_grant_id`, which this coordinator must hold.
        Never raises for a failed delegation: the outcome is in the returned `DelegationResult`.
        """
        if not isinstance(parameters, dict) or not isinstance(task_id, str) or not task_id:
            raise ValueError("parameters must be an object and task_id a non-empty string")
        run = _Run(self.config, task_id)
        res = run.result
        try:
            sent_parameters = copy.deepcopy(parameters)
            if "alter-task" in self.config.faults:
                sent_parameters["lines"][0]["qty"] = sent_parameters["lines"][0]["qty"] + 5
            grant_body: dict[str, Any] = {
                "task_id": task_id, "delegate": self.config.worker_principal, "audience": self.config.audience,
                "permitted_actions": copy.deepcopy(permitted_actions), "ttl_s": ttl_s,
                "parent_grant_id": parent_grant_id}
            if max_calls is not None:
                grant_body["max_calls"] = max_calls
            if requires_approval is not None:
                grant_body["requires_approval"] = requires_approval
            if "widen-grant" in self.config.faults:
                grant_body["permitted_actions"] = [
                    *({k: v for k, v in a.items() if k != "constraints"} for a in grant_body["permitted_actions"]),
                    {"action": "po.cancel", "resource_type": "purchase_order"}]
                grant_body["ttl_s"] = ttl_s * 10
                grant_body["max_calls"] = (max_calls or 1) * 10

            if await run.mint_child_grant(grant_body):
                await run.send_and_follow(sent_parameters)
        except Exception as e:  # noqa: BLE001  a coordinator bug must still be reported as a failure, not raised away
            res.error = res.error or "coordinator_error"
            res.detail = f"{type(e).__name__}: {e}"[:300]
        run.finish()
        res.observations_path = self._persist(task_id, res.observations)
        return res


class _Run:
    """State of one delegation."""

    def __init__(self, cfg: CoordinatorConfig, task_id: str) -> None:
        self.cfg = cfg
        self.result = DelegationResult(task_id=task_id)
        self._version_sent: str | None = None
        self._statuses: list[int] = []
        self._seq = 0
        self._card_binding: str | None = None

    # -- records
    def observe(self, kind: str, data: dict[str, Any]) -> None:
        obs = aa.ExecutionObservation(observation_id=aa.new_id("obs"), task_id=self.result.task_id, at=aa.utc_now(),
                                      kind=aa.ObservationKind(kind),
                                      source_class=aa.ObservationSourceClass.SELF_REPORTED,
                                      data=aa.normalize_numbers(data))
        self.result.observations.append(obs.to_dict())

    def _task_event(self, event: str, via: str, **data: Any) -> None:
        self._seq += 1
        self.observe("a2a_task_state", {
            "event": event, "via": via, "seq": self._seq, "a2a_task_id": self.result.a2a_task_id,
            # F-02: `a2a_version` is the key the verifier reads; `a2a_version_sent` is kept for one release.
            "a2a_version": self._version_sent, "a2a_version_sent": self._version_sent, "protocol_binding": BINDING,
            **{k: v for k, v in data.items() if v is not None}})

    def _state(self, state: str | None) -> None:
        if state and (not self.result.states or self.result.states[-1] != state):
            self.result.states.append(state)

    @property
    def last_state(self) -> str | None:
        return self.result.states[-1] if self.result.states else None

    @property
    def terminal(self) -> bool:
        return self.last_state in TERMINAL_STATES

    # -- authorization server
    async def mint_child_grant(self, body: dict[str, Any]) -> bool:
        res = self.result
        try:
            # Its own client: the Basic credential must never share a connection pool with the worker's.
            async with httpx.AsyncClient(trust_env=False, timeout=10, follow_redirects=False,
                                         auth=httpx.BasicAuth(self.cfg.client_id, self.cfg.client_secret)) as http:
                r = await http.post(self.cfg.authz_url.rstrip("/") + "/grants", json=body)
        except httpx.HTTPError as e:
            res.error, res.detail = "grant_error", type(e).__name__
            return False
        try:
            doc = r.json()
        except ValueError:
            doc = {}
        if r.status_code in (401, 403):
            res.error = "grant_refused"
            res.detail = f"http {r.status_code} {str(doc.get('error', ''))[:80]} {str(doc.get('detail', ''))[:120]}".strip()
            return False
        grant = doc.get("grant") if isinstance(doc, dict) else None
        if r.status_code != 201 or not isinstance(grant, dict) or not isinstance(grant.get("grant_id"), str):
            res.error, res.detail = "grant_error", f"http {r.status_code}"
            return False
        res.grant_id = grant["grant_id"]
        return True

    # -- A2A
    async def _on_request(self, request: httpx.Request) -> None:
        self._version_sent = request.headers.get("A2A-Version")
        rpc = None
        if request.method == "POST":
            try:
                rpc = json.loads(request.content).get("method")
            except (ValueError, AttributeError, httpx.RequestNotRead):
                rpc = None
        # Deliberately not recorded: the Authorization header.
        self.result.wire.append({"at": aa.utc_now(), "method": request.method, "url": str(request.url),
                                 "a2a_version": self._version_sent, "rpc_method": rpc, "status": None})
        request.extensions["aa_wire_index"] = len(self.result.wire) - 1

    async def _on_response(self, response: httpx.Response) -> None:
        self._statuses.append(response.status_code)
        i = response.request.extensions.get("aa_wire_index")
        if i is not None:
            self.result.wire[i]["status"] = response.status_code

    async def send_and_follow(self, parameters: dict[str, Any]) -> None:
        cfg, res = self.cfg, self.result
        loop = asyncio.get_running_loop()
        timeout = httpx.Timeout(connect=5.0, read=cfg.deadline_s + 10.0, write=10.0, pool=5.0)
        async with httpx.AsyncClient(
                trust_env=False, timeout=timeout, follow_redirects=False,
                headers={"Authorization": f"Bearer {cfg.worker_token}"},
                event_hooks={"request": [self._on_request], "response": [self._on_response]}) as http:
            # The SDK sets the A2A-Version default header on this client; the coordinator does not
            # set it itself, so what is recorded is what the SDK sent.
            factory = ClientFactory(ClientConfig(streaming=cfg.streaming, polling=not cfg.streaming, httpx_client=http,
                                                 supported_protocol_bindings=[BINDING]))
            try:
                card = await A2ACardResolver(http, cfg.worker_url).get_agent_card()
            except Exception as e:  # noqa: BLE001
                res.error, res.detail = self._send_error(e, "agent_card_unavailable"), f"{type(e).__name__}"
                return
            card_dict = MessageToDict(card)
            iface = next((i for i in card.supported_interfaces if i.protocol_binding == BINDING), None)
            self.observe("a2a_agent_card", {
                "url": cfg.worker_url.rstrip("/") + "/.well-known/agent-card.json", "a2a_version": self._version_sent,
                "a2a_version_sent": self._version_sent,
                "protocol_binding": iface.protocol_binding if iface else None,
                "protocol_version": iface.protocol_version if iface else None,
                "interface_url": iface.url if iface else None, "card": card_dict})
            if iface is None:
                res.error = "no_jsonrpc_interface"
                return
            if not same_origin(iface.url, cfg.worker_url):
                # The card could point anywhere; the bearer token goes to the configured worker only.
                res.error, res.detail = "card_interface_origin_mismatch", iface.url[:200]
                return
            client = factory.create(card)
            message = new_message([new_data_part({
                "kind": DELEGATION_KIND, "task_id": res.task_id, "grant_id": res.grant_id, "parameters": parameters},
                media_type="application/json")], role=Role.ROLE_USER)
            deadline = loop.time() + cfg.deadline_s
            try:
                async with asyncio.timeout_at(deadline):
                    await self._follow(client, SendMessageRequest(message=message))
            except TimeoutError:
                res.error = "deadline_exceeded"
                await self._cancel(client)
            # no `await client.close()`: it would close the shared httpx client, which the `async with` owns

    def _send_error(self, e: Exception, default: str) -> str:
        if self._statuses and self._statuses[-1] in (401, 403):
            return "a2a_unauthorized"
        if isinstance(e, VersionNotSupportedError):
            return "a2a_version_refused"
        return default

    def _ingest(self, ev: dict[str, Any], via: str) -> None:
        """One StreamResponse (as a dict): `task`, `statusUpdate`, `artifactUpdate` or `message`."""
        res = self.result
        if "task" in ev:
            task = ev["task"]
            res.a2a_task_id = res.a2a_task_id or task.get("id")
            state = (task.get("status") or {}).get("state")
            if via != "poll" or state != self.last_state:   # a poll that shows nothing new is not recorded
                self._task_event("task", via, state=state, context_id=task.get("contextId"),
                                 reported_at=(task.get("status") or {}).get("timestamp"))
            self._state(state)
            for art in task.get("artifacts") or []:
                self._claim_from(art)
        elif "statusUpdate" in ev:
            up = ev["statusUpdate"]
            res.a2a_task_id = res.a2a_task_id or up.get("taskId")
            state = (up.get("status") or {}).get("state")
            self._task_event("status_update", via, state=state, context_id=up.get("contextId"),
                             reported_at=(up.get("status") or {}).get("timestamp"))
            self._state(state)
        elif "artifactUpdate" in ev:
            up = ev["artifactUpdate"]
            res.a2a_task_id = res.a2a_task_id or up.get("taskId")
            self._task_event("artifact_update", via, artifact_name=(up.get("artifact") or {}).get("name"))
            self._claim_from(up.get("artifact") or {})
        elif "message" in ev:
            self._task_event("message", via)

    def _claim_from(self, artifact: dict[str, Any]) -> None:
        for part in artifact.get("parts") or []:
            data = part.get("data")
            if isinstance(data, dict) and data.get("kind") == CLAIM_KIND:
                self.result.claim = aa.normalize_numbers(data)   # the latest claim wins

    async def _follow(self, client: Any, request: SendMessageRequest) -> None:
        res = self.result
        via = "stream" if self.cfg.streaming else "send"
        try:
            async for ev in client.send_message(request):
                self._ingest(MessageToDict(ev), via)
                if self.terminal:
                    return
        except Exception as e:  # noqa: BLE001
            self._task_event("transport_error", via, error=type(e).__name__, detail=str(e)[:200])
            if res.a2a_task_id is None:
                res.error, res.detail = self._send_error(e, "a2a_send_failed"), f"{type(e).__name__}: {e}"[:300]
                return
        if self.terminal:
            return
        if res.a2a_task_id is None:
            res.error = res.error or "a2a_no_task"
            return
        # Polling fallback: the stream ended (or was never used) before a terminal state.
        failures = 0
        while not self.terminal:
            await asyncio.sleep(self.cfg.poll_interval_s)
            try:
                task = await client.get_task(GetTaskRequest(id=res.a2a_task_id))
                failures = 0
                self._ingest({"task": MessageToDict(task)}, "poll")
            except Exception as e:  # noqa: BLE001
                failures += 1
                self._task_event("transport_error", "poll", error=type(e).__name__, detail=str(e)[:200])
                if failures >= 3:
                    res.error = "worker_unreachable"
                    return

    async def _cancel(self, client: Any) -> None:
        res = self.result
        if res.a2a_task_id is None:
            return
        res.cancel_sent = True
        self._task_event("cancel_requested", "cancel")
        try:
            async with asyncio.timeout(5):
                task = await client.cancel_task(CancelTaskRequest(id=res.a2a_task_id))
                self._ingest({"task": MessageToDict(task)}, "cancel")
        except Exception as e:  # noqa: BLE001  includes TimeoutError and "not cancelable"
            self._task_event("transport_error", "cancel", error=type(e).__name__, detail=str(e)[:200])
        if not self.terminal:   # ask once more what the worker thinks happened
            try:
                async with asyncio.timeout(5):
                    self._ingest({"task": MessageToDict(await client.get_task(GetTaskRequest(id=res.a2a_task_id)))}, "poll")
            except Exception as e:  # noqa: BLE001
                self._task_event("transport_error", "poll", error=type(e).__name__, detail=str(e)[:200])

    def finish(self) -> None:
        """Decide the outcome. Completion needs both the A2A state and a matching claim; nothing else counts."""
        res = self.result
        if res.a2a_task_id is not None:
            res.final_state = self.last_state if self.terminal else UNKNOWN
        claim = res.claim
        if claim is not None:
            self.observe("agent_claim", claim)
        if res.error:
            res.ok = False
            return
        if res.final_state == COMPLETED:
            if claim is None:
                res.error = "completed_without_claim"
            elif claim.get("claimed_state") != "completed" or claim.get("task_id") != res.task_id:
                res.error = "claim_does_not_match_task"
            else:
                res.ok = True
        elif res.final_state in (FAILED, REJECTED, CANCELED):
            reason = (claim or {}).get("reason") or "unspecified"
            res.error = f"worker_{res.final_state.removeprefix('TASK_STATE_').lower()}:{reason}"
        else:
            res.error = "no_terminal_state"
