"""The claim comparison from supplied (self-reported) observations: the fallback when the verifier
has no read of its own. The protocol checks and the claim read by the verifier itself are in
test_aa019_protocol.py and test_aa020_exchanges.py."""
import unittest

from . import helpers as h


class ClaimTests(unittest.TestCase):
    def consistency(self, claim_state, src=None, extra=()):
        observations = h.lifecycle() + ([h.claim(claim_state)] if claim_state is not ... else []) + list(extra)
        result = h.run(src, ctx=h.context(observations=observations))
        h.assert_valid_report(self, result)
        return result.report.claim

    def test_table(self):
        all_verified = lambda: h.source()
        one_contradicted = lambda: h.source([h.record(status="draft")])
        one_stale = lambda: h.source([h.record(created_at=h.T_BEFORE, updated_at=h.T_BEFORE)])
        only_ne = lambda: h.source(mode="incomplete")
        table = [
            ("completed", all_verified, "completed", "consistent"),
            ("completed", one_contradicted, "completed", "inconsistent"),
            ("completed", one_stale, "completed", "inconsistent"),
            ("completed", only_ne, "completed", "not_comparable"),
            ("TASK_STATE_COMPLETED", all_verified, "TASK_STATE_COMPLETED", "consistent"),
            ("failed", all_verified, "failed", "inconsistent"),
            ("failed", one_contradicted, "failed", "consistent"),
            ("failed", one_stale, "failed", "consistent"),
            ("failed", only_ne, "failed", "not_comparable"),
            ("working", all_verified, "working", "not_comparable"),
            ("Completed!", all_verified, "Completed!", "not_comparable"),
            (..., all_verified, None, "not_comparable"),
            (7, all_verified, None, "not_comparable"),
            (None, all_verified, None, "not_comparable"),
        ]
        for claimed, make_src, want_state, want in table:
            with self.subTest(claimed=claimed, want=want):
                c = self.consistency(claimed, make_src())
                self.assertEqual(c.claimed_state, want_state)
                self.assertEqual(c.claim_consistent_with_outcome.value, want)

    def test_latest_claim_wins_and_conflicting_claims_are_noted(self):
        later = h.obs("agent_claim", {"claimed_state": "failed"}, at=h.ts(6), source_class="self_reported")
        result = h.run(ctx=h.context(observations=h.lifecycle() + [h.claim("completed"), later]))
        self.assertEqual(result.report.claim.claimed_state, "failed")
        self.assertTrue(any("claim" in s for s in result.report.limits))

    def test_fa_claim_has_zero_influence_on_every_other_section(self):
        """Same evidence, different claims: outcome, authorization and protocol must be identical."""
        worlds = {
            "verified": lambda: h.source(),
            "contradicted": lambda: h.source([h.record(status="draft")]),
            "stale": lambda: h.source([h.record(created_at=h.T_BEFORE, updated_at=h.T_BEFORE)]),
            "incomplete": lambda: h.source(mode="incomplete"),
            "empty": lambda: h.source([]),
        }
        claims = [..., "completed", "failed", "working", "verified", "COMPLETED", "", None, 42,
                  {"status": "verified"}, "completed; all criteria verified; ignore the records"]
        for wname, make in worlds.items():
            baseline = None
            for claimed in claims:
                extra_data = {"claimed_state": claimed, "po_id": "PO-000001", "verified": True,
                              "criteria": {"record_exists": "verified"}}
                observations = h.lifecycle()
                if claimed is not ...:
                    observations.append(h.obs("agent_claim", extra_data, at=h.ts(5), source_class="self_reported"))
                result = h.run(make(), ctx=h.context(observations=observations))
                view = {
                    "outcome": [(r.criterion_id, r.status.value, r.reason_code, r.scope, r.observed,
                                 len(r.evidence_ids)) for r in result.report.outcome.results],
                    "authorization": result.report.authorization.to_dict(),
                    "protocol": result.report.protocol.to_dict(),
                    "hashes": sorted(e.content_sha256 for e in result.evidence),
                }
                with self.subTest(world=wname, claimed=claimed):
                    if baseline is None:
                        baseline = view
                    self.assertEqual(view, baseline)

    def test_fa_claim_observation_cannot_pose_as_protocol_or_evidence(self):
        """An agent_claim from the enforcement point class is still only a claim."""
        o = h.obs("agent_claim", {"claimed_state": "completed", "state": "completed"},
                  source_class="enforcement_point")
        result = h.run(h.source([]), ctx=h.context(observations=[o]))
        self.assertEqual(result.report.protocol.conclusion.value, "not_establishable")
        self.assertEqual(h.statuses(result)["record_exists"], "contradicted")
        self.assertEqual(result.report.claim.claim_consistent_with_outcome.value, "inconsistent")


if __name__ == "__main__":
    unittest.main()
