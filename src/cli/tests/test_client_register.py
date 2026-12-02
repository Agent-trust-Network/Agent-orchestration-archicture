"""AA-046: the client registers, with the intent, the worker the requester delegates the task to.
No stack is started: registration happens in the verifier's own registry, before any read."""
from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cli import client  # noqa: E402
from aa_verifier import RegistryError  # noqa: E402  (client.py puts verifier/ on the path)

LOOP = "http://127.0.0.1:9"


def new_client() -> client.AssuranceClient:
    return client.AssuranceClient(client.Sources(
        erp_audit_url=LOOP, erp_audit_token="t" * 16, authz_url=LOOP, verifier_secret="s" * 16,
        decision_audit_url=LOOP, decision_audit_token="d" * 16, worker_url="http://127.0.0.1:4000",
        observer_token="o" * 16))


def intent(task_id: str = "task-reg-1"):
    return client.build_intent(task_id=task_id, summary="one order", parameters={},
                               criteria=[client.record_absent("none", match={"vendor_id": "V-101"})])


class Register(unittest.TestCase):
    def test_the_worker_is_registered_with_the_intent_and_hashed(self):
        c = new_client()
        digest = c.register(intent(), worker_url="http://127.0.0.1:4000/", worker_principal_id="worker-ts")
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        worker = c.registry.expected_worker("task-reg-1")
        self.assertEqual((worker.a2a_url, worker.principal_id), ("http://127.0.0.1:4000", "worker-ts"))
        self.assertRegex(c.registry.expected_worker_sha256("task-reg-1"), r"^[0-9a-f]{64}$")

    def test_url_and_principal_go_together_and_cannot_be_replaced(self):
        c = new_client()
        for kw in ({"worker_url": "http://127.0.0.1:4000"}, {"worker_principal_id": "worker-ts"}):
            with self.subTest(kw), self.assertRaises(ValueError):
                c.register(intent(), **kw)
        c.register(intent(), worker_url="http://127.0.0.1:4000", worker_principal_id="worker-ts")
        with self.assertRaises(RegistryError):
            c.register(intent(), worker_url="http://127.0.0.1:4001", worker_principal_id="worker-ts")

    def test_without_a_registration_nothing_is_held(self):
        c = new_client()
        c.register(intent("task-reg-2"))
        self.assertIsNone(c.registry.expected_worker("task-reg-2"))


if __name__ == "__main__":
    unittest.main()
