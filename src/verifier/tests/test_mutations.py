"""Mutation-style property test: start from a world where every criterion is verified, apply
each evidence mutation (and each ordered pair), and assert that no criterion the mutation should
break is still `verified`."""
import copy
import itertools
import unittest

from aa_verifier import SourceResult

from . import helpers as h

V = "verified"


# Each mutation edits a world {"records": [...], "as_of": ts, "complete": bool} in place and names
# the criterion kinds that must no longer be verified afterwards.
def drop_stamp(w):
    for r in w["records"]:
        r.pop("stamped_grant_id", None)


def change_grant(w):
    for r in w["records"]:
        r["stamped_grant_id"] = h.OTHER_GRANT


def flip_complete(w):
    w["complete"] = False


def age_timestamps(w):
    for r in w["records"]:
        r["created_at"] = r["updated_at"] = h.T_BEFORE


def age_snapshot(w):
    w["as_of"] = h.T_NOT_BEFORE


def change_field_type(w):
    for r in w["records"]:
        r["status"] = 7
        r["total_minor"] = str(r["total_minor"])


def duplicate_record(w):
    """A second execution: the same order again under a new id."""
    for r in copy.deepcopy(w["records"]):
        r["po_id"] = str(r["po_id"]) + "-again"
        w["records"].append(r)


def repeat_record_identity(w):
    """The source delivers the same record twice (AA-028): the read is malformed, nothing verifies."""
    w["records"].extend(copy.deepcopy(w["records"]))


def remove_record(w):
    w["records"].clear()


def add_unrelated_record(w):
    w["records"].append(h.record(po_id="PO-777", vendor_id="V-777", stamped_grant_id=h.OTHER_GRANT,
                                 stamped_task_id="task-0002", status="cancelled"))


def add_cancelled_record(w):
    w["records"].append(h.record(po_id="PO-778", vendor_id="V-778", status="cancelled"))


FIELDS = frozenset({"field_equals", "field_in_range", "field_in_set"})
MUTATIONS = [
    (drop_stamp, h.NEEDS_RECORD),
    (change_grant, h.NEEDS_RECORD),
    (flip_complete, h.ALL),
    (age_timestamps, h.NEEDS_RECORD),
    (age_snapshot, h.ALL),
    (change_field_type, FIELDS),
    (duplicate_record, frozenset({"count_equals"})),
    (repeat_record_identity, h.ALL),
    (remove_record, h.NEEDS_RECORD),
    (add_unrelated_record, frozenset()),
    (add_cancelled_record, frozenset({"record_absent"})),
]

# AA-035: the verifier no longer reads the whole collection, so a record delivered twice is seen
# only by a read that returns it. Once the record is no longer under the task's grant (or the
# criterion is not bound) and the criterion's selector does not select it, no read returns it
# and `record_absent` (selector status=cancelled) is not affected by the repetition.
MOVES_RECORD_AWAY = (drop_stamp, change_grant)

# Second mutations that legitimately undo `add_cancelled_record` (they remove the cancelled record,
# move it to another grant or change its status), so record_absent may be verified again.
UNDOES_ADDED_CANCELLED = (remove_record, change_grant, drop_stamp, change_field_type)

BASE_WORLDS = [
    [h.record()],
    [h.record(total_minor=1, currency="USD", version=9)],
    [h.record(total_minor=50000.0, po_id="PO-000009", extra={"nested": [1, 2]})],
]


def run_world(w):
    def hook(query, res):
        return SourceResult(records=res.records, complete=w["complete"], error=None, as_of=res.as_of,
                            method=res.method)
    return h.run(h.source(w["records"], as_of=w["as_of"], hook=hook))


def fresh(records):
    return {"records": copy.deepcopy(records), "as_of": h.T_AS_OF, "complete": True}


class MutationProperty(unittest.TestCase):
    def test_base_worlds_are_fully_verified(self):
        for i, recs in enumerate(BASE_WORLDS):
            with self.subTest(world=i):
                self.assertEqual(set(h.statuses(run_world(fresh(recs))).values()), {V})

    def test_single_mutations(self):
        for i, recs in enumerate(BASE_WORLDS):
            for mutate, broken in MUTATIONS:
                w = fresh(recs)
                mutate(w)
                result = run_world(w)
                h.assert_valid_report(self, result)
                got = h.statuses(result)
                for kind in h.KINDS:
                    with self.subTest(world=i, mutation=mutate.__name__, kind=kind):
                        if kind in broken:
                            self.assertNotEqual(got[kind], V, h.reasons(result)[kind])
                        else:
                            # the mutation is irrelevant to this criterion: no false alarm either
                            self.assertEqual(got[kind], V, h.reasons(result)[kind])

    def test_ordered_pairs_of_mutations(self):
        for i, recs in enumerate(BASE_WORLDS):
            for (m1, b1), (m2, b2) in itertools.permutations(MUTATIONS, 2):
                if m1 is add_cancelled_record and m2 in UNDOES_ADDED_CANCELLED:
                    continue
                if {m1, m2} == {repeat_record_identity, remove_record}:
                    continue                      # no record left to deliver twice
                w = fresh(recs)
                m1(w)
                m2(w)
                result = run_world(w)
                got = h.statuses(result)
                broken = b1 | b2
                if repeat_record_identity in (m1, m2) and (m1 in MOVES_RECORD_AWAY or m2 in MOVES_RECORD_AWAY):
                    broken = broken - {"record_absent"}
                for kind in broken:
                    with self.subTest(world=i, mutations=(m1.__name__, m2.__name__), kind=kind):
                        self.assertNotEqual(got[kind], V, h.reasons(result)[kind])

    def test_unbound_criteria_under_mutation(self):
        """With bound_to_grant=false the stamp mutations are irrelevant; the others still break."""
        unbound = {drop_stamp: frozenset(), change_grant: frozenset()}
        for mutate, broken in MUTATIONS:
            broken = unbound.get(mutate, broken)
            if mutate is add_unrelated_record:
                broken = frozenset({"record_absent"})    # unbound: the foreign cancelled record now counts
            if mutate is repeat_record_identity:
                broken = broken - {"record_absent"}      # read with status=cancelled: the repeated record is not in it
            w = fresh(BASE_WORLDS[0])
            mutate(w)

            def hook(query, res, w=w):
                return SourceResult(records=res.records, complete=w["complete"], error=None, as_of=res.as_of,
                                    method=res.method)
            result = h.run(h.source(w["records"], as_of=w["as_of"], hook=hook), crits=h.criteria(False))
            got = h.statuses(result)
            for kind in broken:
                with self.subTest(mutation=mutate.__name__, kind=kind):
                    self.assertNotEqual(got[kind], V, h.reasons(result)[kind])


if __name__ == "__main__":
    unittest.main()
