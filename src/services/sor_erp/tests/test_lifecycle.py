import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from services.sor_erp import ErpServer, StaticTokenValidator

from .helpers import ADMIN, AUDIT, TOKENS, WRITER_A, FakeClock, call, po_body

REPO_ROOT = Path(__file__).resolve().parents[3]


def port_is_closed(port):
    s = socket.socket()
    s.settimeout(2)
    try:
        return s.connect_ex(("127.0.0.1", port)) != 0
    finally:
        s.close()


class LifecycleTests(unittest.TestCase):
    def test_start_stop_leaves_no_thread_socket_or_temp_file(self):
        before = set(threading.enumerate())
        srv = ErpServer(StaticTokenValidator(TOKENS), AUDIT, admin_port=0, admin_token=ADMIN)
        self.assertIsNone(srv.write_port)
        srv.start()
        ports = [srv.write_port, srv.audit_port, srv.admin_port]
        self.assertEqual(len(set(ports)), 3)
        self.assertEqual(call(srv.write_port, "POST", "/purchase-orders", WRITER_A, po_body())[0], 201)
        self.assertEqual(call(srv.audit_port, "GET", "/audit/purchase-orders", AUDIT)[0], 200)
        self.assertGreater(len(set(threading.enumerate()) - before), 0)
        db_path = srv.db_path
        self.assertTrue(os.path.exists(db_path))
        srv.stop()
        self.assertEqual(set(threading.enumerate()) - before, set())
        for port in ports:
            self.assertTrue(port_is_closed(port), port)
        self.assertFalse(os.path.exists(db_path))
        self.assertFalse(os.path.exists(os.path.dirname(db_path)))
        srv.stop()  # idempotent

    def test_listeners_bind_loopback_only(self):
        with ErpServer(StaticTokenValidator(TOKENS), AUDIT) as srv:
            self.assertEqual(srv._write_httpd.server_address[0], "127.0.0.1")
            self.assertEqual(srv._audit_httpd.server_address[0], "127.0.0.1")
            self.assertNotEqual(srv.write_port, srv.audit_port)

    def test_repeated_cycles_do_not_leak(self):
        before = set(threading.enumerate())
        for _ in range(5):
            with ErpServer(StaticTokenValidator(TOKENS), AUDIT) as srv:
                call(srv.write_port, "POST", "/purchase-orders", WRITER_A, po_body())
        self.assertEqual(set(threading.enumerate()) - before, set())

    def test_configured_db_path_persists_across_restarts(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "erp.sqlite")
            with ErpServer(StaticTokenValidator(TOKENS), AUDIT, db_path=path, clock=FakeClock()) as srv:
                call(srv.write_port, "POST", "/purchase-orders", WRITER_A, po_body("k-1"))
            self.assertTrue(os.path.exists(path))
            with ErpServer(StaticTokenValidator(TOKENS), AUDIT, db_path=path, clock=FakeClock()) as srv:
                status, out = call(srv.write_port, "POST", "/purchase-orders", WRITER_A, po_body("k-1"))
                self.assertEqual((status, out["purchase_order"]["po_id"]), (200, "PO-000001"))
                status, out = call(srv.write_port, "POST", "/purchase-orders", WRITER_A, po_body("k-2"))
                self.assertEqual((status, out["purchase_order"]["po_id"]), (201, "PO-000002"))
                out = call(srv.audit_port, "GET", "/audit/change-log", AUDIT)[1]
                self.assertEqual(([e["seq"] for e in out["records"]], out["snapshot_version"]), ([1, 2], 2))

    def test_vendors_are_seeded_deterministically(self):
        import sqlite3

        rows = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "erp.sqlite")
                with ErpServer(StaticTokenValidator(TOKENS), AUDIT, db_path=path):
                    pass
                conn = sqlite3.connect(path)
                rows.append(conn.execute("SELECT * FROM vendors ORDER BY vendor_id").fetchall())
                conn.close()
        self.assertEqual(rows[0], rows[1])
        self.assertIn("V-100", [r[0] for r in rows[0]])
        self.assertGreaterEqual(len(rows[0]), 3)


class EntryPointTests(unittest.TestCase):
    def spawn(self, extra_args=(), env_extra=None):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        tokens = os.path.join(d.name, "tokens.json")
        with open(tokens, "w") as f:
            json.dump(TOKENS, f)
        env = dict(os.environ, SOR_ERP_AUDIT_TOKEN=AUDIT)
        env.update(env_extra or {})
        proc = subprocess.Popen(
            [sys.executable, "-m", "services.sor_erp", "--tokens-file", tokens, *extra_args],
            cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close(), proc.stderr.close()))
        return proc

    def test_prints_one_json_line_and_stops_cleanly_on_sigterm(self):
        proc = self.spawn()
        info = json.loads(proc.stdout.readline())
        self.assertEqual(info["host"], "127.0.0.1")
        self.assertIsNone(info["admin_port"])
        self.assertNotIn(AUDIT, json.dumps(info))
        status, out = call(info["write_port"], "POST", "/purchase-orders", WRITER_A, po_body())
        self.assertEqual(status, 201)
        status, out = call(info["audit_port"], "GET", "/audit/purchase-orders?stamped_grant_id=G-A", AUDIT)
        self.assertEqual((status, len(out["records"]), out["complete"]), (200, 1, True))
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=15), 0)
        self.assertEqual(proc.stdout.read(), "")
        self.assertTrue(port_is_closed(info["write_port"]))
        self.assertTrue(port_is_closed(info["audit_port"]))

    def test_refuses_to_start_without_an_audit_token(self):
        env = {k: v for k, v in os.environ.items() if k != "SOR_ERP_AUDIT_TOKEN"}
        proc = subprocess.run([sys.executable, "-m", "services.sor_erp"], cwd=REPO_ROOT, env=env,
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")

    def test_without_a_validator_every_write_is_denied(self):
        env = dict(os.environ, SOR_ERP_AUDIT_TOKEN=AUDIT)
        proc = subprocess.Popen([sys.executable, "-m", "services.sor_erp"], cwd=REPO_ROOT, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close(), proc.stderr.close()))
        info = json.loads(proc.stdout.readline())
        self.assertEqual(call(info["write_port"], "POST", "/purchase-orders", WRITER_A, po_body())[0], 401)
        self.assertEqual(call(info["audit_port"], "GET", "/audit/purchase-orders", AUDIT)[1]["records"], [])
        proc.send_signal(signal.SIGINT)
        self.assertEqual(proc.wait(timeout=15), 0)

    def test_admin_port_via_entry_point(self):
        proc = self.spawn(["--admin-port", "0"], {"SOR_ERP_ADMIN_TOKEN": ADMIN})
        info = json.loads(proc.stdout.readline())
        self.assertIsInstance(info["admin_port"], int)
        status, out = call(info["admin_port"], "POST", "/admin/faults", ADMIN, {"audit_unavailable": True})
        self.assertEqual(status, 200)
        self.assertEqual(call(info["audit_port"], "GET", "/audit/denials", AUDIT)[0], 503)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=15), 0)


if __name__ == "__main__":
    unittest.main()
