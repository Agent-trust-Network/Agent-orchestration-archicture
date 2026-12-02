"""Run the ERP MCP server: ``python -m services.erp_mcp --erp-url http://127.0.0.1:<write port>``.

Environment (secrets never on the command line):
  AA_AUTHZ_URL             base URL of the simulated authorization server (loopback)
  AA_PEP_CLIENT_SECRET     this component's client secret there (client id "erp-mcp" unless AA_PEP_CLIENT_ID)
  AA_PEP_SERVICE_KEY       hex, at least 32 bytes; the same value the ERP's validator was started with
  AA_DECISION_AUDIT_TOKEN  the verifier's credential for the decision log
  AA_POLICY_DIR            optional; default is the repository's policy/ directory
Prints one JSON line with the ports, then serves until SIGTERM or SIGINT.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading

from . import PEP_ID
from .clients import AuthzClient
from .enforcer import Enforcer
from .server import HOST, ErpMcpServer


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m services.erp_mcp", description="ERP MCP server (enforcement point).")
    p.add_argument("--erp-url", required=True, help="the ERP write API, e.g. http://127.0.0.1:8001")
    p.add_argument("--port", type=int, default=0, help="MCP port; 0 lets the OS choose (default)")
    p.add_argument("--audit-port", type=int, default=0, help="decision log port; 0 lets the OS choose (default)")
    args = p.parse_args(argv)
    env = os.environ
    missing = [k for k in ("AA_AUTHZ_URL", "AA_PEP_CLIENT_SECRET", "AA_PEP_SERVICE_KEY", "AA_DECISION_AUDIT_TOKEN")
               if not env.get(k)]
    if missing:
        print("missing environment: %s" % ", ".join(missing), file=sys.stderr)
        return 2
    pep_id = env.get("AA_PEP_CLIENT_ID", PEP_ID)
    enforcer = Enforcer(AuthzClient(env["AA_AUTHZ_URL"], pep_id, env["AA_PEP_CLIENT_SECRET"]),
                        service_key=bytes.fromhex(env["AA_PEP_SERVICE_KEY"]), policy_dir=env.get("AA_POLICY_DIR") or None,
                        pep_id=pep_id)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    server = ErpMcpServer(enforcer, args.erp_url, env["AA_DECISION_AUDIT_TOKEN"], port=args.port,
                          audit_port=args.audit_port)
    server.start()
    try:
        print(json.dumps({"service": "erp_mcp", "pep_id": pep_id, "host": HOST, "mcp_port": server.port,
                          "mcp_path": "/mcp", "decision_audit_port": server.audit_port,
                          "policy_sha256": enforcer.engine.policy_sha256, "pdp": enforcer.engine.pdp,
                          "pid": os.getpid()}), flush=True)
        stop.wait()
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
