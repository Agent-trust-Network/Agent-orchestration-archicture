"""canonical_json, normalize_numbers, sha256_hex, new_id, utc_now, parse_ts, parse_json."""
import datetime as dt
import hashlib
import os
import subprocess
import sys
import unittest

from . import CONTRACTS_DIR, FIXTURES

import aa_contracts as aa


class CanonicalJson(unittest.TestCase):
    def test_exact_bytes(self):
        obj = {"b": [1, True, None, "é/\"\n"], "a": {"z": -0, "y": 10 ** 20}, "": "\U0001f600"}
        self.assertEqual(
            aa.canonical_json(obj),
            '{"":"\U0001f600","a":{"y":100000000000000000000,"z":0},"b":[1,true,null,"é/\\"\\n"]}'.encode("utf-8"))

    def test_key_order_does_not_matter(self):
        a = {"x": 1, "y": {"b": 2, "a": [3, {"q": 1, "p": 2}]}}
        b = {"y": {"a": [3, {"p": 2, "q": 1}], "b": 2}, "x": 1}
        self.assertEqual(aa.canonical_json(a), aa.canonical_json(b))
        self.assertNotEqual(aa.canonical_json([1, 2]), aa.canonical_json([2, 1]))

    def test_numbers(self):
        self.assertEqual(aa.canonical_json({"n": 500.0}), b'{"n":500}')
        self.assertEqual(aa.canonical_json(-0.0), b"0")
        self.assertEqual(aa.canonical_json(True), b"true")
        self.assertEqual(aa.canonical_json(1), b"1")
        with self.assertRaises(aa.ContractError) as cm:
            aa.canonical_json({"a": [0, {"amount": 499.99}]})
        self.assertEqual(cm.exception.path, "/a/1/amount")
        self.assertEqual(aa.canonical_json({"amount": 499.99}, allow_fractional=True), b'{"amount":499.99}')
        for bad in (float("nan"), float("inf"), float("-inf")):
            for allow in (False, True):
                with self.subTest(bad=bad, allow=allow), self.assertRaises(aa.ContractError):
                    aa.canonical_json({"x": bad}, allow_fractional=allow)

    def test_rejects_non_json(self):
        for bad in ({1: "a"}, {"a": b"x"}, {"a": {1, 2}}, {"a": object()}, {"a": "\ud800"}, {None: 1}):
            with self.subTest(bad=repr(bad)), self.assertRaises(aa.ContractError):
                aa.canonical_json(bad)

    def test_accepts_records_enums_tuples(self):
        p = aa.Principal.from_dict({"principal_id": "a", "kind": "agent"})
        self.assertEqual(aa.canonical_json(p), b'{"kind":"agent","principal_id":"a"}')
        self.assertEqual(aa.canonical_json({"k": aa.PrincipalKind.HUMAN, "t": (1, 2)}), b'{"k":"human","t":[1,2]}')

    def test_byte_stable_across_processes_and_hash_seeds(self):
        code = (
            "import sys, hashlib; sys.path.insert(0, sys.argv[1]); import aa_contracts as aa, pathlib\n"
            "h = hashlib.sha256()\n"
            "for p in sorted(pathlib.Path(sys.argv[2]).glob('*.json')):\n"
            "    d = aa.parse_json(p.read_bytes())\n"
            "    h.update(aa.canonical_json(d, allow_fractional=True))\n"
            "    h.update(aa.canonical_json(aa.DEF_TYPES[p.name.split('.')[0]].from_dict(d), allow_fractional=True))\n"
            "print(h.hexdigest())\n")
        digests = set()
        for seed in ("0", "1", "424242"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            out = subprocess.run([sys.executable, "-c", code, str(CONTRACTS_DIR), str(FIXTURES / "valid")],
                                 env=env, capture_output=True, text=True, check=True)
            digests.add(out.stdout.strip())
        self.assertEqual(len(digests), 1, digests)
        self.assertEqual(len(digests.pop()), 64)

    def test_round_trip_through_parse_json(self):
        obj = {"a": [1, "x", None, {"b": False}]}
        self.assertEqual(aa.parse_json(aa.canonical_json(obj)), obj)


class NormalizeNumbers(unittest.TestCase):
    def test_integral_floats_become_ints(self):
        src = {"amount": 420.0, "n": [1.0, 2.5, -0.0, 1e20], "s": "1.0", "b": True, "z": None, "i": 7}
        out = aa.normalize_numbers(src)
        self.assertEqual(out, {"amount": 420, "n": [1, 2.5, 0, 10 ** 20], "s": "1.0", "b": True, "z": None, "i": 7})
        self.assertIs(type(out["amount"]), int)
        self.assertIs(type(out["n"][0]), int)
        self.assertIs(type(out["n"][1]), float)
        self.assertIs(type(out["n"][2]), int)
        self.assertIs(out["b"], True)
        self.assertIs(type(src["amount"]), float, "input must not be mutated")

    def test_non_finite_rejected(self):
        with self.assertRaises(aa.ContractError) as cm:
            aa.normalize_numbers({"a": [float("nan")]})
        self.assertEqual(cm.exception.path, "/a/0")

    def test_protobuf_quirk_end_to_end(self):
        wire = {"criterion_id": "c", "kind": "count_equals", "source_id": "s",
                "selector": {"collection": "purchase_orders", "match": {"line_count": 1.0}}, "expected_count": 1.0}
        clean = aa.parse_json(aa.canonical_json(wire))
        self.assertEqual(aa.canonical_json(aa.Criterion.from_dict(aa.normalize_numbers(wire))),
                         aa.canonical_json(aa.Criterion.from_dict(clean)))


class Hashing(unittest.TestCase):
    def test_sha256_hex(self):
        self.assertEqual(aa.sha256_hex(b""), hashlib.sha256(b"").hexdigest())
        self.assertEqual(aa.sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        with self.assertRaises(TypeError):
            aa.sha256_hex("abc")

    def test_canonical_sha256(self):
        self.assertEqual(aa.canonical_sha256({"b": 1, "a": 2}), aa.sha256_hex(b'{"a":2,"b":1}'))
        self.assertEqual(aa.canonical_sha256({"b": 1.0, "a": 2}), aa.canonical_sha256({"a": 2, "b": 1}))


class Ids(unittest.TestCase):
    def test_new_id(self):
        ids = {aa.new_id("task") for _ in range(500)}
        self.assertEqual(len(ids), 500)
        for i in ids:
            self.assertRegex(i, r"\Atask-[0-9a-f]{32}\Z")
        for bad in ("", "Task", "a b", "a-b", "1a", None, "a/b"):
            with self.subTest(bad=bad), self.assertRaises(aa.ContractError):
                aa.new_id(bad)


class Timestamps(unittest.TestCase):
    def test_parse_ts(self):
        utc = dt.timezone.utc
        self.assertEqual(aa.parse_ts("2026-11-16T10:00:00Z"), dt.datetime(2026, 11, 16, 10, tzinfo=utc))
        self.assertEqual(aa.parse_ts("2026-11-16T10:00:00+00:00"), dt.datetime(2026, 11, 16, 10, tzinfo=utc))
        self.assertEqual(aa.parse_ts("2026-11-16T10:00:00.5Z").microsecond, 500000)
        self.assertEqual(aa.parse_ts("2026-11-16T10:00:00.123456789Z").microsecond, 123456)
        self.assertEqual(aa.parse_ts("2024-02-29T23:59:59Z").day, 29)
        self.assertIsNotNone(aa.parse_ts("2026-11-16T10:00:00Z").tzinfo)

    def test_parse_ts_rejects(self):
        for bad in ("", "2026-11-16", "2026-11-16T10:00Z", "2026-11-16T10:00:00", "2026-11-16T10:00:00+01:00",
                    "2026-11-16T10:00:00-00:00", "2026-11-16T10:00:00.Z", "2025-02-29T00:00:00Z",
                    "2026-11-16T10:00:60Z", " 2026-11-16T10:00:00Z", "2026-11-16T10:00:00Z ", "2026-11-16T10:00:00z",
                    "20261116T100000Z", 0, None, b"2026-11-16T10:00:00Z", dt.datetime(2026, 1, 1)):
            with self.subTest(bad=bad), self.assertRaises(aa.ContractError):
                aa.parse_ts(bad)

    def test_utc_now_and_format_ts(self):
        before = dt.datetime.now(dt.timezone.utc)
        s = aa.utc_now()
        after = dt.datetime.now(dt.timezone.utc)
        self.assertRegex(s, r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z\Z")
        self.assertTrue(before <= aa.parse_ts(s) <= after)
        aa.validate(s, "Timestamp")
        cet = dt.timezone(dt.timedelta(hours=1))
        self.assertEqual(aa.format_ts(dt.datetime(2026, 11, 16, 11, 0, 0, tzinfo=cet)), "2026-11-16T10:00:00.000000Z")
        with self.assertRaises(aa.ContractError):
            aa.format_ts(dt.datetime(2026, 11, 16, 11, 0, 0))
        # lexical order equals time order for helper-produced timestamps
        a, b = aa.format_ts(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)), aa.utc_now()
        self.assertLess(a, b)


class ParseJson(unittest.TestCase):
    def test_strict(self):
        self.assertEqual(aa.parse_json(b'{"a": [1, 2.5, null]}'), {"a": [1, 2.5, None]})
        self.assertEqual(aa.parse_json('{"a": 1}'), {"a": 1})
        for bad in (b'{"a": 1, "a": 2}', b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}', b"{", b"\xff",
                    b'{"a": {"b": 1, "b": 1}}', 5):
            with self.subTest(bad=bad), self.assertRaises(aa.ContractError):
                aa.parse_json(bad)


if __name__ == "__main__":
    unittest.main()
