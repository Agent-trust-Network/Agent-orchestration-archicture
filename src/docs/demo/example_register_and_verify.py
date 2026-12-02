"""Register an intent, let the agents work, verify, print the report: the pieces used directly.

    .venv/bin/python docs/demo/example_register_and_verify.py

Runs from a fresh clone (after `uv sync --frozen` and `npm ci --ignore-scripts` in
agents/worker_ts). It starts its own stack on 127.0.0.1 with ports picked by the operating
system, and stops it again. Exit code 0 means the script ran; it says nothing about the report.

WHAT IS REAL HERE: the A2A exchange between the Python coordinator (a2a-sdk) and the TypeScript
worker (a2a-js) as two processes; the MCP call from the worker to the enforcement point; the
Cedar policy decision; the verifier.

WHAT IS SIMULATED OR SIMPLIFIED, so that nobody reads more into the output than is there:
  * The ERP (the "system of record") is a small simulator written for this project (SQLite).
  * The authorization server is a simulator written for this project. No real identity provider.
  * Both agents are scripted. No LLM decides anything; the worker always does create, submit.
  * This script plays the requester, and it also holds the verifier's credentials. In a real
    deployment those are different parties; here everything is one trust domain, one machine.
  * The stack is started through the test harness (harness/e2e/topology.py): the authorization
    server, the ERP and the enforcement point run inside this process, the worker under Node.
  * Not security-certified. See docs/review/ for what independent review found.
"""
from __future__ import annotations

import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "harness" / "e2e"))

from cli import client  # noqa: E402  (puts contracts/ and verifier/ on sys.path)

import run_e2e  # noqa: E402  the harness runner: reused for two small helpers only
from topology import Topology, http_json  # noqa: E402  the harness topology: starts and stops the stack
from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig  # noqa: E402

TASK_ID = "task-example-" + client.aa.new_id("t")[-8:]
PARAMETERS = {"vendor_id": "V-100", "currency": "USD", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}
CREATE = {"action": "po.create", "resource_type": "purchase_order",
          "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 150000, "currency_in": ["USD"]}}
SUBMIT = {"action": "po.submit", "resource_type": "purchase_order"}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aa-example-") as tmp:
        topo = Topology(pathlib.Path(tmp) / "logs").start()          # the whole local stack
        try:
            tb = topo.tb                                             # in-process services and their secrets

            # 1. The requester says what is asked, with typed criteria. Each criterion is about
            #    records in the system of record, and each will get its own result.
            started_at = client.now()
            intent = client.build_intent(
                task_id=TASK_ID, created_at=started_at,
                summary="One submitted purchase order for V-100 totalling 45000, none for V-101",
                parameters=PARAMETERS,
                criteria=[
                    client.count_equals("one-order-V-100", match={"vendor_id": "V-100"}, expected_count=1),
                    client.field_equals("status-submitted", match={"vendor_id": "V-100"},
                                        field="status", expected="submitted"),
                    client.field_equals("total-matches", match={"vendor_id": "V-100"},
                                        field="total_minor", expected=45000),
                    client.record_absent("no-order-V-101", match={"vendor_id": "V-101"}),
                ])

            # 2. Configure the verifier with its three sources, each read with the verifier's own
            #    credential, and register the intent with it directly (never through an agent),
            #    together with the worker the task is delegated to: its A2A URL and its principal
            #    id. The verifier observes that server and no other.
            assurance = client.AssuranceClient(client.Sources(
                erp_audit_url=tb.erp_audit_url, erp_audit_token=tb.erp_audit_token,                # system of record
                authz_url=tb.authz_url, verifier_secret=tb.client_secrets["verifier"],              # grants
                decision_audit_url=tb.decision_audit_url, decision_audit_token=tb.decision_audit_token,          # decisions
                worker_url=topo.worker_url, observer_token=topo.observer_token))                    # A2A observer
            digest = assurance.register(intent, worker_url=topo.worker_url, worker_principal_id="worker-ts")
            print(f"registered intent {TASK_ID}  sha256 {digest}")

            # 3. The requester gives the coordinator a grant (simulated authorization server), and
            #    the real coordinator delegates to the real worker over A2A. The coordinator
            #    narrows the grant for the worker; no credential travels in an A2A message.
            status, body = http_json(tb.authz.port, "POST", "/grants",
                                     headers=run_e2e.basic("requester-1", tb.client_secrets["requester-1"]),
                                     body={"task_id": TASK_ID, "delegate": "coordinator-py", "audience": "erp-mcp",
                                           "permitted_actions": [CREATE, SUBMIT], "max_calls": 6, "ttl_s": 120})
            if status != 201:
                print(f"the authorization server refused the root grant: HTTP {status} {body}", file=sys.stderr)
                return 2
            coordinator = Coordinator(CoordinatorConfig(
                authz_url=tb.authz_url, client_id="coordinator-py", client_secret=tb.client_secrets["coordinator-py"],
                worker_url=topo.worker_url, worker_token=topo.coordinator_token,
                observations_dir=str(pathlib.Path(tmp) / "coordinator")))
            done = coordinator.delegate_sync(PARAMETERS, body["grant"]["grant_id"], task_id=TASK_ID,
                                             permitted_actions=[CREATE, SUBMIT], max_calls=2, ttl_s=60)
            # What the agents say. This is a claim; nothing below relies on it.
            print(f"the agents say: A2A state {done.final_state}, claim {done.claim}")

            # 4. Verify. The verifier looks up the A2A task on the worker itself, with its own
            #    read-only credential, and reads the enforcement point's MCP exchange log. The
            #    coordinator's own account is optional and self-reported: it can only subtract
            #    from the protocol conclusion, never add, and never touches the outcome.
            result = assurance.verify(TASK_ID, started_at=started_at, completed_at=client.now(),
                                      observations=coordinator.observations(TASK_ID))

            print()
            print(assurance.report_text(result))        # three separate conclusions; no combined result
            print()
            print(f"evidence items the verifier collected itself: {len(result.evidence)}")
            # result.report is an aa_contracts.AssuranceReport; result.report.to_dict() is the JSON form.
        finally:
            teardown = topo.stop()                      # stops everything and checks nothing is left
        print(f"stack stopped: {'clean' if teardown['clean'] else teardown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
