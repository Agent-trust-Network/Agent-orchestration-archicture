"""Run the simulated ERP: ``python3 -m services.sor_erp`` from the repository root.

Secrets come from the environment, never from the command line:
  SOR_ERP_AUDIT_TOKEN   required; the audit API's bearer token
  SOR_ERP_ADMIN_TOKEN   required only with --admin-port
Prints one JSON line with the ports, then serves until SIGTERM or SIGINT.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import signal
import sys
import threading

from .auth import DenyAllValidator, StaticTokenValidator
from .server import HOST, ErpServer


def _load_validator(args):
    if args.validator:
        module, _, factory = args.validator.partition(":")
        return getattr(importlib.import_module(module), factory)()
    if args.tokens_file:
        with open(args.tokens_file, encoding="utf-8") as f:
            return StaticTokenValidator(json.load(f))
    return DenyAllValidator()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python3 -m services.sor_erp", description="Simulated ERP (purchase orders).")
    p.add_argument("--write-port", type=int, default=0, help="0 lets the OS choose (default)")
    p.add_argument("--audit-port", type=int, default=0, help="0 lets the OS choose (default)")
    p.add_argument("--admin-port", type=int, default=None, help="enable the fault admin listener (off by default)")
    p.add_argument("--db", default=None, help="SQLite file; default is a temporary file removed on exit")
    p.add_argument("--tokens-file", default=None, help="JSON table of test tokens for StaticTokenValidator")
    p.add_argument("--validator", default=None, help="module:factory returning a TokenValidator (for AA-008)")
    p.add_argument("--fault-seed", type=int, default=0)
    args = p.parse_args(argv)

    audit_token = os.environ.get("SOR_ERP_AUDIT_TOKEN")
    if not audit_token:
        print("SOR_ERP_AUDIT_TOKEN must be set", file=sys.stderr)
        return 2
    admin_token = os.environ.get("SOR_ERP_ADMIN_TOKEN")
    if args.admin_port is not None and not admin_token:
        print("SOR_ERP_ADMIN_TOKEN must be set when --admin-port is used", file=sys.stderr)
        return 2

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    server = ErpServer(_load_validator(args), audit_token, db_path=args.db, write_port=args.write_port,
                       audit_port=args.audit_port, admin_port=args.admin_port, admin_token=admin_token,
                       fault_seed=args.fault_seed)
    server.start()
    try:
        print(json.dumps({
            "service": "sor_erp", "simulated": True, "host": HOST, "write_port": server.write_port,
            "audit_port": server.audit_port, "admin_port": server.admin_port, "db_path": server.db_path,
            "pid": os.getpid()}), flush=True)
        stop.wait()
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
