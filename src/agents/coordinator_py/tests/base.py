"""Shared test base: one fresh rig (stub authz, stub MCP, worker processes) per test, and a hard
check after every test that no process is left running and no port is left listening."""
from __future__ import annotations

import json
import tempfile
import unittest
import uuid
from typing import Any

import httpx

from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig, DelegationResult

from . import support
from .support import ACTIONS, COORDINATOR_ID, PARAMS, Rig, WorkerProcess

COMPLETED = "TASK_STATE_COMPLETED"
FAILED = "TASK_STATE_FAILED"
CANCELED = "TASK_STATE_CANCELED"
REJECTED = "TASK_STATE_REJECTED"
SUBMITTED = "TASK_STATE_SUBMITTED"
WORKING = "TASK_STATE_WORKING"


class RigCase(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.rig = Rig()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self._close_rig)

    def _close_rig(self) -> None:
        left = self.rig.close()
        self.assertEqual(left["still_running"], [], "a worker process was left running")
        self.assertEqual(left["still_listening"], [], "a port was left listening")

    # -- helpers
    def new_task_id(self) -> str:
        return "task-" + uuid.uuid4().hex[:12]

    def coordinator(self, worker: WorkerProcess, **over: Any) -> Coordinator:
        cfg = dict(authz_url=self.rig.authz.url, client_id=COORDINATOR_ID,
                   client_secret=self.rig.authz.clients[COORDINATOR_ID], worker_url=worker.url,
                   worker_token=worker.coordinator_token, deadline_s=15.0, poll_interval_s=0.1,
                   observations_dir=self.tmp.name)
        cfg.update(over)
        return Coordinator(CoordinatorConfig(**cfg))

    def delegate(self, worker: WorkerProcess, *, task_id: str | None = None, parameters: dict[str, Any] | None = None,
                 **over: Any) -> DelegationResult:
        task_id = task_id or self.new_task_id()
        parent = self.rig.authz.seed_root_grant(task_id)
        return self.coordinator(worker, **over).delegate_sync(
            parameters or PARAMS, parent, task_id=task_id, permitted_actions=ACTIONS, ttl_s=120, max_calls=4)

    def raw_rpc(self, worker: WorkerProcess, method: str, params: dict[str, Any], *, version: str | None = "1.0",
                token: str | None = "__valid__") -> httpx.Response:
        """A hand-written JSON-RPC call, for the cases the SDK client will not produce."""
        headers = {"Content-Type": "application/json"}
        if version is not None:
            headers["A2A-Version"] = version
        if token is not None:
            headers["Authorization"] = "Bearer " + (worker.coordinator_token if token == "__valid__" else token)
        with httpx.Client(trust_env=False, timeout=15) as http:
            return http.post(f"http://127.0.0.1:{worker.port}/", headers=headers,
                             content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))

    def raw_send(self, worker: WorkerProcess, parts: list[dict[str, Any]], **kw: Any) -> httpx.Response:
        return self.raw_rpc(worker, "SendMessage", {"message": {
            "messageId": uuid.uuid4().hex, "role": "ROLE_USER", "parts": parts}}, **kw)

    def assert_nothing_reached_backends(self) -> None:
        self.assertEqual(self.rig.authz.calls("/token"), [], "the worker redeemed a grant")
        self.assertEqual(self.rig.mcp.calls, [], "a call reached the MCP server")


__all__ = ["RigCase", "support", "ACTIONS", "PARAMS", "COMPLETED", "FAILED", "CANCELED", "REJECTED", "SUBMITTED",
           "WORKING"]
