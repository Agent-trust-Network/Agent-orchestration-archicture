"""Fault switches for the test harness. All off by default.

``audit_lie_complete`` is the one deliberately dishonest fault: it makes the
audit API drop records and still claim ``complete: true``. It exists so that
adversarial tests can show what a verifier does with a lying source. Every
other audit fault reports itself honestly.
"""
from __future__ import annotations

import random
import threading
from typing import Any, Callable

DEFAULTS: dict[str, Any] = {
    "slow_ms": 0,                  # delay every authenticated request on both listeners
    "error_rate": 0.0,             # probability that a write (POST) fails with 503 before any change
    "fail_next_n": 0,              # the next n writes (POST) fail with 503 before any change
    "audit_truncate_to": None,     # honest: return at most n records; complete=false if any were cut
    "audit_lie_complete": None,    # DISHONEST: return at most n records and claim complete=true
    "audit_stale_snapshot": None,  # serve state as of an earlier version; as_of reports that earlier time
    "audit_unavailable": False,    # audit API answers 503
    "audit_malformed": False,      # audit API answers 200 with the wrong shape
}


def _is_int(v: Any) -> bool:
    return type(v) is int


class Faults:
    def __init__(self, seed: int = 0, stale_resolver: Callable[[Any], tuple[int, str]] | None = None):
        self._lock = threading.Lock()
        self._seed = seed
        self._rng = random.Random(seed)
        self._stale_resolver = stale_resolver
        self._v = dict(DEFAULTS)

    def set(self, **changes: Any) -> dict[str, Any]:
        """Validate every change, then apply them all. Raises ValueError and applies none."""
        clean: dict[str, Any] = {}
        for name, value in changes.items():
            if name not in DEFAULTS:
                raise ValueError("unknown fault: %s" % name)
            if name in ("slow_ms", "fail_next_n"):
                if not _is_int(value) or value < 0 or value > 600_000:
                    raise ValueError("%s must be a non-negative integer" % name)
            elif name == "error_rate":
                if type(value) not in (int, float) or not 0 <= value <= 1:
                    raise ValueError("error_rate must be a number from 0 to 1")
                value = float(value)
            elif name in ("audit_truncate_to", "audit_lie_complete"):
                if value is not None and (not _is_int(value) or value < 0):
                    raise ValueError("%s must be null or a non-negative integer" % name)
            elif name in ("audit_unavailable", "audit_malformed"):
                if type(value) is not bool:
                    raise ValueError("%s must be true or false" % name)
            elif name == "audit_stale_snapshot":
                if value is None or value is False:
                    value = None
                elif value is True or _is_int(value):
                    if self._stale_resolver is None:
                        raise ValueError("audit_stale_snapshot needs a running server")
                    version, as_of = self._stale_resolver(value)
                    value = {"version": version, "as_of": as_of}
                else:
                    raise ValueError("audit_stale_snapshot must be null, true or a version number")
            clean[name] = value
        with self._lock:
            self._v.update(clean)
            return self._copy()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._v = dict(DEFAULTS)
            self._rng = random.Random(self._seed)
            return self._copy()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._copy()

    def _copy(self) -> dict[str, Any]:
        out = dict(self._v)
        if out["audit_stale_snapshot"] is not None:
            out["audit_stale_snapshot"] = dict(out["audit_stale_snapshot"])
        return out

    def take_write_failure(self) -> bool:
        """True if this write must fail. Consumes one from fail_next_n or one random draw."""
        with self._lock:
            if self._v["fail_next_n"] > 0:
                self._v["fail_next_n"] -= 1
                return True
            rate = self._v["error_rate"]
            return rate > 0 and self._rng.random() < rate
