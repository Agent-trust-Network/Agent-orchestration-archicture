"""Run one delegation by hand. From the repository root:

    AA_COORDINATOR_CLIENT_SECRET=... AA_COORDINATOR_TOKEN=... \\
    .venv/bin/python -m agents.coordinator_py --authz-url http://127.0.0.1:PORT --worker-url http://127.0.0.1:PORT \\
        --task-id task-1 --parent-grant-id grant-... --parameters '{"vendor_id": ...}' --permitted-actions '[...]'

Prints the DelegationResult as one JSON document. Exit code 0 when the task completed, 1 otherwise.
Secrets are read from the environment only, so they do not show in the process list.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .coordinator import LEGAL_FAULTS, Coordinator, CoordinatorConfig


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m agents.coordinator_py", description=__doc__.split("\n")[0])
    p.add_argument("--authz-url", default=os.environ.get("AA_AUTHZ_URL"), required="AA_AUTHZ_URL" not in os.environ)
    p.add_argument("--worker-url", default=os.environ.get("AA_WORKER_URL"), required="AA_WORKER_URL" not in os.environ)
    p.add_argument("--client-id", default=os.environ.get("AA_COORDINATOR_CLIENT_ID", "coordinator-py"))
    p.add_argument("--worker-principal", default="worker-ts")
    p.add_argument("--audience", default="erp-mcp")
    p.add_argument("--task-id", required=True)
    p.add_argument("--parent-grant-id", required=True)
    p.add_argument("--parameters", required=True, help="JSON object: vendor_id, currency, lines")
    p.add_argument("--permitted-actions", required=True, help="JSON array of PermittedAction for the child grant")
    p.add_argument("--max-calls", type=int)
    p.add_argument("--ttl-s", type=int, default=120)
    p.add_argument("--deadline-s", type=float, default=30.0)
    p.add_argument("--no-streaming", action="store_true", help="SendMessage then poll GetTask")
    p.add_argument("--observations-dir", default=os.environ.get("AA_OBSERVATIONS_DIR"))
    p.add_argument("--fault", action="append", default=[], choices=sorted(LEGAL_FAULTS),
                   help="harness only; off by default")
    a = p.parse_args(argv)
    secret, token = os.environ.get("AA_COORDINATOR_CLIENT_SECRET"), os.environ.get("AA_COORDINATOR_TOKEN")
    if not secret or not token:
        p.error("set AA_COORDINATOR_CLIENT_SECRET and AA_COORDINATOR_TOKEN in the environment")
    coord = Coordinator(CoordinatorConfig(
        authz_url=a.authz_url, client_id=a.client_id, client_secret=secret, worker_url=a.worker_url,
        worker_token=token, worker_principal=a.worker_principal, audience=a.audience, deadline_s=a.deadline_s,
        streaming=not a.no_streaming, observations_dir=a.observations_dir, faults=tuple(a.fault)))
    res = coord.delegate_sync(json.loads(a.parameters), a.parent_grant_id, task_id=a.task_id,
                              permitted_actions=json.loads(a.permitted_actions), ttl_s=a.ttl_s, max_calls=a.max_calls)
    json.dump(res.to_dict(), sys.stdout, indent=1)
    sys.stdout.write("\n")
    return 0 if res.ok else 1


if __name__ == "__main__":
    sys.exit(main())
