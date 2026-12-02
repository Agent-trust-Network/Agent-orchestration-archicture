"""Round 5, part 1: URL normalisation of the registered worker against the observer's URL.

No stack. For each pair (registered URL, observer URL) it says whether the engine would run the
observer (observations.observe_a2a compares `observer.base_url` with the registered, normalised URL).

FAIL = two spellings that name DIFFERENT servers are treated as the same (a wrong match), or a spelling
reaches a server other than the one compared. INFO = a spelling of the SAME server that does not match
(honest work then gets `not_establishable`; never a wrong `conformant`).

    .venv/bin/python docs/review/scripts-05/r5_a2_urls.py
"""
from __future__ import annotations

from _c5 import attempt, finish
from aa_verifier import A2AObserver
from aa_verifier.registry import RegistryError, normal_a2a_url


def norm(u):
    try:
        return normal_a2a_url(u)
    except ValueError as e:
        return "REFUSED(%s)" % str(e)[:40]


def base(u):
    try:
        return A2AObserver(u, "tok").base_url
    except ValueError as e:
        return "REFUSED(%s)" % str(e)[:40]


SAME = [  # (registered, observer) naming the same server
    ("http://127.0.0.1:8080", "http://127.0.0.1:8080/"),
    ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
    ("http://LOCALHOST:8080", "http://localhost:8080"),
    ("http://localhost:8080", "http://LOCALHOST:8080"),
    ("http://127.0.0.1", "http://127.0.0.1:80"),
    ("http://127.0.0.1:80", "http://127.0.0.1"),
    ("http://127.0.0.1:080", "http://127.0.0.1:80"),
    ("HTTP://127.0.0.1:8080", "http://127.0.0.1:8080"),
    ("http://[::1]:8080", "http://[::1]:8080"),
    ("http://[0:0:0:0:0:0:0:1]:8080", "http://[::1]:8080"),
    ("http://localhost:8080", "http://127.0.0.1:8080"),            # same machine, different name
    ("http://127.0.0.1:8080/a2a", "http://127.0.0.1:8080"),        # worker served under a path
    ("http://127.0.0.1:8080/" + "w" * 300, "http://127.0.0.1:8080"),
]
DIFFERENT = [  # (registered, observer) naming different servers or different paths
    ("http://127.0.0.1:8080", "http://127.0.0.1:8081"),
    ("http://127.0.0.1:8080", "https://127.0.0.1:8080"),
    ("http://127.0.0.2:8080", "http://127.0.0.1:8080"),
    ("http://user@127.0.0.1:8080", "http://127.0.0.1:8080"),
    ("http://127.0.0.1:8080@127.0.0.2:8080", "http://127.0.0.2:8080"),
    ("http://127.0.0.1:8080/..", "http://127.0.0.1:8080"),
    ("http://127.0.0.1:8080/%2e%2e", "http://127.0.0.1:8080"),
    ("http://127.0.0.1:8080?x", "http://127.0.0.1:8080"),
    ("http://127.0.0.1:8080#x", "http://127.0.0.1:8080"),
    ("http://127.0.0.1:8080\\@127.0.0.2:8080", "http://127.0.0.2:8080"),
    ("http://127.0.0.1:8080/ ", "http://127.0.0.1:8080"),
    ("http://127.0.0.1.:8080", "http://127.0.0.1:8080"),
]


def main():
    def same():
        rows, misses = [], 0
        for reg, ob in SAME:
            r, b = norm(reg), base(ob)
            ok = r == b
            misses += not ok
            rows.append("%s | %s -> %s" % (reg[:40], ob, "match" if ok else "NO MATCH (%s vs %s)" % (r[:45], b[:45])))
        return None, "%d of %d spellings of the same server do not match: %s" % (misses, len(SAME), "; ".join(rows))
    attempt("U-SAME", same)

    def diff():
        wrong = []
        for reg, ob in DIFFERENT:
            r, b = norm(reg), base(ob)
            if r == b:
                wrong.append("%s ~ %s" % (reg, ob))
        return bool(wrong), "%d different-server pairs compared equal: %s" % (len(wrong), wrong or "none")
    attempt("U-DIFF", diff)

    def principal():
        from aa_verifier import ExpectedWorker
        got = {}
        for p in ("worker-ts ", "worker-ts ", "worker‑ts", "WORKER-TS", "worker-ts​"):
            try:
                ExpectedWorker("http://127.0.0.1:1", p)
                got[repr(p)] = "accepted"
            except RegistryError:
                got[repr(p)] = "refused"
        return None, "look-alike principal ids at registration (a mismatch only ever gives not_establishable): %s" % got
    attempt("U-PRINC", principal)
    finish()


if __name__ == "__main__":
    main()
