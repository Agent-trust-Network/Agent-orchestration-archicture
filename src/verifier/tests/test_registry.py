import unittest

import aa_contracts as aa
from aa_verifier import IntentRegistry, RegistryError

from . import helpers as h


class RegistryTests(unittest.TestCase):
    def test_register_stores_canonical_hash(self):
        reg = IntentRegistry()
        it = h.intent()
        digest = reg.register(it)
        self.assertEqual(digest, aa.canonical_sha256(it))
        self.assertEqual(reg.sha256(h.TASK), digest)
        self.assertEqual(reg.get(h.TASK), it)

    def test_identical_reregistration_is_idempotent(self):
        reg = IntentRegistry()
        self.assertEqual(reg.register(h.intent()), reg.register(h.intent()))

    def test_fa_reregistration_with_different_criteria_is_refused(self):
        reg = IntentRegistry()
        reg.register(h.intent())
        weaker = h.intent(h.criteria()[:1])
        with self.assertRaises(RegistryError):
            reg.register(weaker)
        self.assertEqual(len(reg.get(h.TASK).acceptance_criteria), 6)

    def test_only_task_intent_records_are_accepted(self):
        reg = IntentRegistry()
        with self.assertRaises(RegistryError):
            reg.register(h.intent().to_dict())

    def test_duplicate_criterion_ids_are_refused(self):
        c = h.criteria()
        c[1]["criterion_id"] = c[0]["criterion_id"]
        with self.assertRaises(RegistryError):
            IntentRegistry().register(h.intent(c))

    def test_unknown_task_raises(self):
        with self.assertRaises(RegistryError):
            IntentRegistry().get("nope")

    def test_fa_engine_refuses_task_without_registered_intent(self):
        eng = h.engine()
        with self.assertRaises(RegistryError):
            eng.verify(h.context(task_id="task-unregistered", grants=[], decisions=[], observations=[]))


if __name__ == "__main__":
    unittest.main()
