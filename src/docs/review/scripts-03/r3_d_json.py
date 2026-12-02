"""Round 3, part 4: the linear depth scanner (aa_verifier/jsonlimits.py) against Python's json.

Reference depth is computed two independent ways: by walking the value json.loads returns, and by
a character-level automaton written here. PASS = the scanner agrees / time is linear."""
from __future__ import annotations

import json
import random
import sys
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from _c3 import aa, attempt, finish  # noqa: E402
from aa_verifier import jsonlimits  # noqa: E402

MAXD = 32


def value_depth(v) -> int:
    best, stack = 0, [(v, 1)]
    while stack:
        x, d = stack.pop()
        if isinstance(x, dict):
            best = max(best, d)
            stack.extend((c, d + 1) for c in x.values())
        elif isinstance(x, list):
            best = max(best, d)
            stack.extend((c, d + 1) for c in x)
    return best


def automaton_depth(text: str) -> int:
    """Max bracket depth outside strings, char by char (for text json.loads accepts)."""
    depth = best = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            best = max(best, depth)
        elif ch in "]}":
            depth -= 1
    return best


def scan_says_too_deep(data) -> bool:
    try:
        jsonlimits.scan_depth(data, MAXD)
        return False
    except jsonlimits.LimitError:
        return True


def parse_outcome(data):
    """-> ("value", v) | ("limit", msg) | ("invalid", msg) | ("OTHER", exception name)"""
    try:
        return "value", jsonlimits.parse(data, max_depth=MAXD)
    except jsonlimits.LimitError as e:
        return "limit", str(e)
    except aa.ContractError as e:
        return "invalid", str(e)[:80]
    except BaseException as e:  # noqa: BLE001
        return "OTHER", type(e).__name__


STRINGS = ['""', '"["', '"]"', '"{[{["', '"\\""', '"\\\\"', '"\\\\\\""', '"\\\\\\\\"', '"a\\"[\\"b"', '"\\u0022["',
           '"\\u005c"', '"\\u005c\\"["', '"\\\\u0022"', '"é["', '"\\ud83d\\ude00{"', '"\\n\\t\\/\\b"', '"}\\\\"',
           '"\\\\\\\\\\"[[[["', '"' + "\\\\" * 50 + '"', '"' + "\\\\" * 51 + '\\"["', '"' + "[" * 100 + '"',
           '" [ÿ"', '"\\"\\"\\"\\"["']


def nest(depth: int, leaf: str, rnd: random.Random, obj_ratio=0.5) -> str:
    out, close = [], []
    for i in range(depth):
        if rnd.random() < obj_ratio:
            out.append("{" + rnd.choice(STRINGS) + ":")
            close.append("}")
        else:
            pre = (rnd.choice(STRINGS) + ",") if rnd.random() < 0.5 else ""
            out.append("[" + pre)
            close.append("," + rnd.choice(STRINGS) + "]" if rnd.random() < 0.3 else "]")
    return "".join(out) + leaf + "".join(reversed(close))


def main() -> None:
    rnd = random.Random(20261117)

    def d01():
        """Valid JSON, depth 0..40, strings full of brackets, quotes and backslashes."""
        n = mism = 0
        worst = ""
        for depth in list(range(0, 41)) * 60:
            text = nest(depth, rnd.choice(STRINGS + ["1", "null", "[]", "{}", '{"a":[]}']), rnd)
            try:
                v = json.loads(text)
            except ValueError:
                continue
            n += 1
            true = value_depth(v)
            assert true == automaton_depth(text), (true, automaton_depth(text), text[:200])
            for data in (text, text.encode("utf-8")):
                if scan_says_too_deep(data) != (true > MAXD):
                    mism += 1
                    worst = text[:120]
        return mism > 0, "%d valid documents, as str and bytes: %d disagreement(s) %s" % (n, mism, worst)
    attempt("D01", d01)

    def d02():
        """Exactly at and one over the limit, with every string placed just inside the deepest level."""
        bad = []
        for s_ in STRINGS:
            for depth, expect in ((MAXD, False), (MAXD + 1, True), (MAXD - 1, False)):
                for opener, closer, wrap in (("[", "]", "%s"), ('{"k":', "}", "%s"), ("[" + s_ + ",", "]", "%s")):
                    text = opener * depth + (wrap % s_) + closer * depth
                    json.loads(text)
                    if scan_says_too_deep(text.encode()) != expect:
                        bad.append((depth, s_[:20], opener[:6]))
                    kind, _ = parse_outcome(text.encode())
                    if (kind == "limit") != expect or kind in ("OTHER", "invalid"):
                        bad.append(("parse", kind, depth, s_[:20]))
        return bool(bad), "depth 31/32/33 x %d strings x 3 shapes: %d wrong %s" % (len(STRINGS), len(bad), bad[:3])
    attempt("D02", d02)

    def d03():
        """A quote-related token at every offset around 64 KiB and 1 MiB boundaries (buffer edges)."""
        bad = 0
        n = 0
        for boundary in (4096, 65536, 1 << 20):
            for shift in range(-3, 4):
                for tok in ('\\"', '\\\\', '\\\\\\"', '"],["', '\\u0022'):
                    pad = "a" * (boundary + shift - 2)
                    for depth in (MAXD, MAXD + 1):
                        text = "[" * (depth - 1) + '["' + pad + tok + '[[[["' + "]" + "]" * (depth - 1)
                        try:
                            v = json.loads(text)
                        except ValueError:
                            continue
                        n += 1
                        if scan_says_too_deep(text.encode()) != (value_depth(v) > MAXD):
                            bad += 1
        return bad > 0, "%d documents with tokens across 4 KiB / 64 KiB / 1 MiB offsets: %d disagreement(s)" % (n, bad)
    attempt("D03", d03)

    def d04():
        """Invalid JSON: whatever the scanner says, parse must refuse it and must not crash."""
        cases = {
            "unterminated string": '["abc',
            "unterminated escaped": '["' + '\\"' * 1000,
            "lone backslash end": '["\\',
            "closers first": "]" * 100 + "[" * 120,
            "negative then deep": "}" * 50 + "[" * 82 + "]" * 82,
            "mismatched": "[" * 10 + "}" * 10,
            "deep unclosed": "[" * 33,
            "deep in key position": '{"a":' * 33 + "1" + "}" * 33 + "x",
            "5000 deep": "[" * 5000 + "]" * 5000,
            "100000 deep": "[" * 100000 + "]" * 100000,
            "100000 deep objects": '{"a":' * 100000 + "1" + "}" * 100000,
            "quote hides depth": '"' + "[" * 100000,
            "string then deep": '"x"' + "[" * 100000 + "]" * 100000,
            "single quotes": "['" + "[" * 40 + "']",
            "comment": "/* \" */" + "[" * 40 + "]" * 40,
            "bom": "﻿[1]",
            "nul": "[\x00]",
            "nan": "[NaN]",
            "dup keys": '{"a":1,"a":2}',
            "trailing comma": "[1,]",
            "raw newline in string": '["a\nb"]',
            "bad escape": '["\\x41"]',
            "lone surrogate escape": '["\\ud800"]',
        }
        bad = []
        notes = []
        for name, text in cases.items():
            try:
                json.loads(text)
                valid = True
            except (ValueError, RecursionError):
                valid = False
            kind, info = parse_outcome(text.encode("utf-8", "surrogatepass"))
            if kind == "OTHER" or (kind == "value" and not valid):
                bad.append((name, kind, info if kind == "OTHER" else ""))
            if kind == "value" or (valid and kind != "value"):
                notes.append("%s: json=%s verifier=%s" % (name, "valid" if valid else "invalid", kind))
        return bool(bad), "%d invalid/edge inputs: %d accepted-or-crashed %s | differences from json: %s" % (
            len(cases), len(bad), bad, notes)
    attempt("D04", d04)

    def d05():
        """Valid JSON that the verifier refuses (other than depth > 32)."""
        cases = {"float": "[1.5]", "exp": "[1e3]", "big int": "[" + "9" * 400 + "]", "neg zero": "[-0]",
                 "empty key": '{"":1}', "unicode escapes": '["\\u00e9\\ud83d\\ude00"]', "deep 32": "[" * 32 + "]" * 32,
                 "long string 4MB": '["' + "x" * 4_000_000 + '"]', "escaped slash": '["\\/"]',
                 "scalar top": "7", "string top": '"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["',
                 "ws": " \n\t[ 1 , 2 ] \r\n", "100k flat": "[" + ",".join(["1"] * 100000) + "]",
                 "500001 values": "[" + ",".join(["1"] * 500001) + "]"}
        refused = []
        for name, text in cases.items():
            json.loads(text)
            kind, info = parse_outcome(text.encode())
            if kind != "value":
                refused.append("%s -> %s (%s)" % (name, kind, info[:50]))
        unexpected = [r for r in refused if not r.startswith(("500001 values", "big int", "float", "exp"))]
        return bool(unexpected), "%d valid documents; refused: %s" % (len(cases), refused)
    attempt("D05", d05)

    def d06():
        """Random byte soup from the structural alphabet: the scanner and parse never crash, and whenever
        json accepts the text the scanner's verdict is the true one."""
        alphabet = ['"', "\\", "[", "]", "{", "}", ",", ":", "a", "1", " ", "\\\\", '\\"', "é"]
        n = valid = bad = 0
        for _ in range(200000):
            text = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 24)))
            n += 1
            try:
                deep = scan_says_too_deep(text.encode())
            except BaseException as e:  # noqa: BLE001
                bad += 1
                continue
            try:
                v = json.loads(text)
            except ValueError:
                continue
            valid += 1
            if deep != (value_depth(v) > MAXD):
                bad += 1
        return bad > 0, "%d random strings (%d valid JSON): %d crash/disagreement" % (n, valid, bad)
    attempt("D06", d06)

    def d07():
        """Time: adversarial bodies at 1, 2, 4, 8 MB. Linear means 8 MB costs about 8x 1 MB."""
        shapes = {
            "escaped quotes, unterminated": lambda n: b'["' + b'\\"' * (n // 2),
            "backslash runs + quote": lambda n: b'["' + (b"\\" * 62 + b'\\"') * (n // 64),
            "one long backslash run": lambda n: b'["' + b"\\" * n,
            "tiny strings": lambda n: b"[" + b'"",' * (n // 3) + b'""]',
            "strings of one escaped quote": lambda n: b"[" + b'"\\"",' * (n // 5) + b'""]',
            "brackets only": lambda n: b"[],[]" * (n // 5),
            "quote, bracket alternating": lambda n: b'"[' * (n // 2),
            "plain text": lambda n: b'["' + b"a" * n + b'"]',
        }
        slow, rows = [], []
        for name, make in shapes.items():
            times = []
            for mb in (1, 2, 4, 8):
                data = make(mb * 1_000_000)
                t0 = time.perf_counter()
                try:
                    jsonlimits.scan_depth(data, MAXD)
                except jsonlimits.LimitError:
                    pass
                times.append(time.perf_counter() - t0)
            ratio = times[3] / max(times[0], 1e-6)
            t0 = time.perf_counter()
            kind, _ = parse_outcome(make(8_000_000))
            full = time.perf_counter() - t0
            rows.append("%s: scan %.3f/%.3f/%.3f/%.3fs (8MB/1MB = %.1fx), whole parse of 8 MB %.2fs -> %s" % (
                name, *times, ratio, full, kind))
            if ratio > 16 or times[3] > 2.0 or full > 5.0:
                slow.append(name)
        print("\n".join("        " + r for r in rows))
        return bool(slow), "8 adversarial shapes up to the 8 MB response cap; not linear or over 2 s scan / 5 s parse: %s" % (slow or "none")
    attempt("D07", d07)

    finish()


if __name__ == "__main__":
    main()
