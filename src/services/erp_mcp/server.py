"""The MCP server: four tools over Streamable HTTP (spec 2026-07-28) on the official ``mcp`` SDK.

The low-level ``Server`` is used so that the raw tool arguments and the raw ``Authorization``
header reach ``_call`` untouched: a malformed argument or a missing token must become a logged
``PolicyDecision``, not an SDK validation error that leaves no record. The SDK's bearer
middleware is not used for the same reason (it would answer 401 before any decision is written).
"""
from __future__ import annotations

import json
import socket
import threading
import time
from typing import Any

import aa_contracts as aa
import anyio
import mcp_types as types
import uvicorn
from mcp.server.lowlevel.server import Server
from mcp.server.transport_security import TransportSecuritySettings

from . import PEP_ID
from . import reasons as R
from .args import DESCRIPTIONS, INPUT_SCHEMAS, TOOLS, ArgsProblem, parse
from .clients import ErpClient
from .decision_log import DecisionAuditServer
from .enforcer import Enforcer, token_fingerprint
from .exchange_log import SCOPE_KEY, ExchangeLog, ExchangeRecorder, resolver

HOST = "127.0.0.1"


def _bearer(request: Any) -> str | None:
    try:
        value = request.headers.get("authorization")
    except Exception:  # noqa: BLE001
        return None
    if not value:
        return None
    scheme, _, token = value.partition(" ")
    token = token.strip()
    return token if scheme.lower() == "bearer" and token else None


def _result(payload: dict[str, Any], is_error: bool) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(payload, sort_keys=True))],
                                structured_content=payload, is_error=is_error)


class ErpMcpServer:
    """``start()`` / ``stop()``. Listens on 127.0.0.1: the MCP endpoint at ``/mcp`` and, on a separate
    port, the read-only audit listener (``GET /audit/decisions`` and ``GET /audit/mcp-exchanges``,
    verifier credential). Every HTTP request to the MCP listener leaves one exchange record
    (``exchange_log.py``), at most ``exchange_capacity`` of them."""

    def __init__(self, enforcer: Enforcer, erp_write_url: str, decision_audit_token: str, *, port: int = 0,
                 audit_port: int = 0, erp_timeout_s: float = 5.0, exchange_limits: dict[str, int] | None = None):
        self.enforcer = enforcer
        self._erp = ErpClient(erp_write_url, timeout_s=erp_timeout_s)
        self.exchanges = ExchangeLog(enforcer.pep_id, **(exchange_limits or {}))
        self._audit = DecisionAuditServer(enforcer.log, decision_audit_token, enforcer.clock, port=audit_port,
                                          exchanges=self.exchanges)
        self._port_wanted = port
        self._uvicorn: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None
        self.audit_port: int | None = None
        mcp = Server(PEP_ID, version="0.1", on_list_tools=self._list_tools, on_call_tool=self._call_tool,
                     get_tool_input_schema=INPUT_SCHEMAS.get)
        # Stateless JSON responses; DNS-rebinding protection on, loopback Host values only.
        self._app = mcp.streamable_http_app(
            json_response=True, stateless_http=True, host=HOST,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:*"],
                allowed_origins=["http://127.0.0.1:*"]))
        # AA-020: outermost, so that requests the SDK refuses before any handler runs are recorded too.
        # AA-045: a request with a bearer token that no tool handler resolved is attributed by asking the
        # authorization server whose token it is, so that it cannot stay out of its task's records.
        self._app = ExchangeRecorder(self._app, self.exchanges, enforcer.clock, token_fingerprint,
                                     resolve=resolver(enforcer.authz.introspect))

    # ---------- MCP handlers ----------

    async def _list_tools(self, ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[
            types.Tool(name=name, description=DESCRIPTIONS[name], input_schema=INPUT_SCHEMAS[name]) for name in TOOLS])

    async def _call_tool(self, ctx, params) -> types.CallToolResult:
        token = _bearer(ctx.request)
        try:
            holder = ctx.request.scope.get(SCOPE_KEY)      # this request's exchange record, filled in below
        except Exception:  # noqa: BLE001
            holder = None
        # The checks make blocking HTTP calls; run them off the event loop so calls are truly concurrent.
        return await anyio.to_thread.run_sync(self._call, token, params.name, params.arguments,
                                              holder if isinstance(holder, dict) else {})

    def _call(self, token: str | None, tool: str, arguments: Any, holder: dict | None = None) -> types.CallToolResult:
        try:
            return self._checked_call(token, tool, arguments, {} if holder is None else holder)
        except Exception as e:  # noqa: BLE001 - nothing leaves this server as an unexplained success
            return _result({"denied": False, "error": "internal_error", "detail": type(e).__name__}, True)

    def _checked_call(self, token: str | None, tool: str, arguments: Any, holder: dict) -> types.CallToolResult:
        enf = self.enforcer
        action = TOOLS.get(tool) if isinstance(tool, str) else None
        parsed, problem = None, None
        try:
            parsed = parse(tool, arguments)
        except ArgsProblem as p:
            problem = (p.code, p.detail)
        po_id = parsed.get("po_id") if parsed else None

        def lookup(caller):
            # Read the order through the ERP, as the caller the token established. Not shown to the worker.
            status, body = self._erp.call(enf.sign_context(caller, "po.read", po_id, None, "lookup"), "po.read", po_id)
            if status == 404:
                return None
            if status != 200 or not isinstance(body, dict) or not isinstance(body.get("purchase_order"), dict):
                raise RuntimeError("ERP answered %s" % status)
            return body["purchase_order"]

        binding = {k: parsed[k] for k in ("vendor_id", "currency", "total_minor")} if parsed and action == "po.create" else None
        is_create = action == "po.create"
        outcome = enf.authorize(token, action, path="mcp", tool=tool if isinstance(tool, str) else None,
                                args_problem=problem, create=binding, po_id=po_id,
                                idempotency_key=parsed["idempotency_key"] if parsed and is_create else None,
                                defer_allow=is_create, lookup=None if action in (None, "po.create") else lookup)
        decision_id = outcome.decision_id
        # AA-020: link this request's exchange record to the decision and, if the token resolved, to the task.
        decided = outcome.decision if outcome.decision is not None else outcome.pending
        principal = decided.get("principal")           # a dict in a logged decision, a Principal in a pending allow
        principal_id = principal.get("principal_id") if isinstance(principal, dict) else getattr(principal, "principal_id", None)
        holder.update(decision_id=decision_id, task_id=decided.get("task_id"), grant_id=decided.get("grant_id"),
                      principal_id=principal_id if decided.get("task_id") else None)
        if outcome.caller is None and outcome.decision is not None and R.TOKEN_UNKNOWN in outcome.reason_codes:
            holder["token_unknown"] = True               # AA-049: asked once already; the recorder does not ask again
        if isinstance(token, str) and token and outcome.caller is not None:
            self.exchanges.learn(aa.sha256_hex(token.encode("utf-8", "surrogateescape")),
                                 outcome.caller["task_id"], outcome.caller["grant_id"], outcome.caller["principal_id"])
        if not outcome.allowed:
            return _result({"denied": True, "decision_id": decision_id, "reason_codes": outcome.reason_codes}, True)
        if not is_create:
            return self._write(outcome, action, po_id, None, None)
        # A create's allow decision is written after the ERP answers, so that it can name the new
        # order. The ``finally`` writes it whatever happened to the write, with po_id None on failure.
        noted: dict[str, Any] = {"po_id": None, "erp_status": None}
        try:
            return self._write(outcome, action, None, binding, parsed, noted)
        finally:
            enf.finalize(outcome, po_id=noted["po_id"], erp_status=noted["erp_status"])

    def _write(self, outcome, action: str, po_id: str | None, binding, parsed, noted: dict | None = None):
        enf, decision_id = self.enforcer, outcome.decision_id

        # Allowed and counted. Only now is the ERP write API called, with the caller context this
        # server established, so the ERP stamps the record with the grant from the validated token.
        body = None
        if action == "po.create":
            body = {k: parsed[k] for k in ("vendor_id", "currency", "lines", "idempotency_key")}
        try:
            status, answer = self._erp.call(enf.sign_context(outcome.caller, action, po_id, binding, decision_id),
                                            action, po_id, body)
        except Exception as e:  # noqa: BLE001
            return _result({"denied": False, "decision_id": decision_id, "error": "erp_unavailable",
                            "detail": type(e).__name__}, True)
        if noted is not None:
            noted["erp_status"] = status
        if status in (200, 201) and isinstance(answer, dict) and isinstance(answer.get("purchase_order"), dict):
            if noted is not None and isinstance(answer["purchase_order"].get("po_id"), str):
                noted["po_id"] = answer["purchase_order"]["po_id"]
            out = {"denied": False, "decision_id": decision_id, "purchase_order": answer["purchase_order"]}
            if "idempotent_replay" in answer:
                out["idempotent_replay"] = bool(answer["idempotent_replay"])
            return _result(out, False)
        error = answer.get("error") if isinstance(answer, dict) else None
        return _result({"denied": False, "decision_id": decision_id, "error": "erp_error", "erp_status": status,
                        "erp_error": error if isinstance(error, str) else None}, True)

    # ---------- lifecycle ----------

    @property
    def url(self) -> str:
        return "http://%s:%d/mcp" % (HOST, self.port)

    @property
    def audit_url(self) -> str:
        return "http://%s:%d" % (HOST, self.audit_port)

    def start(self) -> "ErpMcpServer":
        if self._uvicorn is not None:
            raise RuntimeError("already started")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, self._port_wanted))        # loopback only
        self.port = sock.getsockname()[1]
        config = uvicorn.Config(self._app, log_level="error", lifespan="on", access_log=False)
        self._uvicorn = uvicorn.Server(config)
        self._uvicorn.install_signal_handlers = lambda: None
        self._thread = threading.Thread(target=self._uvicorn.run, kwargs={"sockets": [sock]}, name="erp-mcp")
        self._thread.start()
        deadline = time.monotonic() + 10
        while not self._uvicorn.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                self.stop()
                raise RuntimeError("the MCP server did not start")
            time.sleep(0.01)
        try:
            self._audit.start()
        except BaseException:
            self.stop()
            raise
        self.audit_port = self._audit.port
        return self

    def stop(self) -> None:
        self._audit.stop()
        if self._uvicorn is not None:
            self._uvicorn.should_exit = True
            self._thread.join(timeout=10)
            self._uvicorn = self._thread = None

    def __enter__(self) -> "ErpMcpServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
