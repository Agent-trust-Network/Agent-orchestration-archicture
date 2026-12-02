"""Run the simulated authorization server: ``python -m services.authz`` from the repository root.

Client secrets come from a JSON file named by the environment variable AUTHZ_CLIENTS_FILE (never
from the command line): ``{"<client_id>": {"kind": "human|agent|service", "secret": "..."}, ...}``.
Prints one JSON line with the port, then serves until SIGTERM or SIGINT. Secrets are never printed.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading

from .server import HOST, AuthzServer


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m services.authz", description="Simulated authorization server.")
    p.add_argument("--port", type=int, default=0, help="0 lets the OS choose (default)")
    p.add_argument("--verifier-id", default="verifier")
    args = p.parse_args(argv)
    path = os.environ.get("AUTHZ_CLIENTS_FILE")
    if not path:
        print("AUTHZ_CLIENTS_FILE must name a JSON file of client secrets", file=sys.stderr)
        return 2
    with open(path, encoding="utf-8") as f:
        principals = json.load(f)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    server = AuthzServer(principals, port=args.port, verifier_id=args.verifier_id)
    server.start()
    try:
        print(json.dumps({"service": "authz", "simulated": True, "host": HOST, "port": server.port,
                          "clients": sorted(principals), "pid": os.getpid()}), flush=True)
        stop.wait()
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
