"""Canonical JSON, hashing, ids and timestamps. Standard library only."""
from __future__ import annotations

import datetime as _dt
import enum
import hashlib
import json
import math
import re
import secrets
from typing import Any

from .errors import ContractError, join, type_name

# --------------------------------------------------------------------------- JSON values

_KEEP, _INTEGRAL_TO_INT, _CANONICAL_STRICT, _CANONICAL_FRACTIONAL = range(4)


def to_jsonable(obj: Any) -> Any:
    """Turn contract records, enums and tuples into plain dict/list/str values (deep copy).
    Anything else is passed through untouched for the strict walkers to judge."""
    if getattr(type(obj), "__aa_record__", False):
        return obj.to_dict()
    if isinstance(obj, enum.Enum):
        return obj.value
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    return obj


def _walk(value: Any, path: str, mode: int) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ContractError(path, "string is not encodable as UTF-8 (lone surrogate)") from None
        return value if type(value) is str else str(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ContractError(path, "NaN and Infinity are not JSON numbers")
        if mode == _KEEP:
            return value
        if value.is_integer():
            return int(value)
        if mode == _CANONICAL_STRICT:
            raise ContractError(path, "non-integral float in canonical JSON; use integer minor units or a "
                                      "decimal string, or pass allow_fractional=True")
        return value
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ContractError(path, f"object key must be a string, got {type_name(k)}")
            out[_walk(k, join(path, k), mode)] = _walk(v, join(path, k), mode)
        return out
    if isinstance(value, list):
        return [_walk(v, join(path, i), mode) for i, v in enumerate(value)]
    raise ContractError(path, f"not a JSON value: {type_name(value)}")


def ensure_json(value: Any, path: str = "") -> Any:
    """Check that `value` is made only of JSON types (dict with string keys, list, str, int,
    finite float, bool, None) and return a deep copy. Numbers are left as they are."""
    return _walk(value, path, _KEEP)


def normalize_numbers(obj: Any) -> Any:
    """Return a deep copy in which every integral float (420.0, -0.0, 1e20) is an int.

    Use on anything that crossed A2A/protobuf: `google.protobuf.Struct` has only doubles, so
    integers arrive as floats. Non-integral floats are kept. NaN/Infinity raise ContractError.
    """
    return _walk(to_jsonable(obj), "", _INTEGRAL_TO_INT)


def canonical_json(obj: Any, *, allow_fractional: bool = False) -> bytes:
    """Deterministic UTF-8 JSON bytes for hashing and comparison.

    Keys sorted by Unicode code point, no insignificant whitespace, non-ASCII emitted as UTF-8
    (not \\u escapes). Integers stay integers; integral floats are emitted as integers (so 500
    and 500.0 hash the same). Non-integral floats raise ContractError unless
    `allow_fractional=True`, in which case they use Python's shortest round-trip repr.
    NaN/Infinity always raise. Accepts contract records, enums and tuples.
    """
    mode = _CANONICAL_FRACTIONAL if allow_fractional else _CANONICAL_STRICT
    clean = _walk(to_jsonable(obj), "", mode)
    text = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return text.encode("utf-8")


def parse_json(data: bytes | str) -> Any:
    """Strict JSON parse: rejects duplicate object keys, NaN/Infinity and invalid UTF-8."""

    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ContractError("", f"duplicate object key {k!r}")
            out[k] = v
        return out

    def constant(name):
        raise ContractError("", f"{name} is not a JSON number")

    if not isinstance(data, (bytes, bytearray, str)):
        raise ContractError("", f"expected bytes or str, got {type_name(data)}")
    try:
        text = bytes(data).decode("utf-8") if not isinstance(data, str) else data
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except ContractError:
        raise
    except (ValueError, RecursionError) as exc:  # JSONDecodeError and UnicodeDecodeError are ValueErrors
        raise ContractError("", f"invalid JSON: {exc}") from None


# --------------------------------------------------------------------------- hashing and ids

def sha256_hex(data: bytes) -> str:
    """Lower-case hex SHA-256 of bytes. Text must be encoded by the caller, on purpose."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("sha256_hex needs bytes; use canonical_sha256(obj) for JSON values")
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(obj: Any, *, allow_fractional: bool = False) -> str:
    """sha256_hex(canonical_json(obj))."""
    return sha256_hex(canonical_json(obj, allow_fractional=allow_fractional))


_PREFIX_RE = re.compile(r"[a-z][a-z0-9_]*", re.ASCII)


def new_id(prefix: str) -> str:
    """Opaque id `<prefix>-<32 hex chars>` (128 random bits from `secrets`).
    Prefix: lower-case ASCII letter, then letters, digits or underscore."""
    if not isinstance(prefix, str) or not _PREFIX_RE.fullmatch(prefix):
        raise ContractError("", f"invalid id prefix {prefix!r}")
    return f"{prefix}-{secrets.token_hex(16)}"


# --------------------------------------------------------------------------- timestamps

_TS_RE = re.compile(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:Z|\+00:00)", re.ASCII)


def parse_ts(value: Any, path: str = "") -> _dt.datetime:
    """Parse an RFC 3339 UTC timestamp into an aware `datetime` (tzinfo UTC).

    Accepted: `YYYY-MM-DDTHH:MM:SS[.fraction]` followed by `Z` or `+00:00`, upper-case only.
    Rejected: any other offset (the schema says timestamps are UTC), `-00:00`, a missing offset,
    a space separator, leap second `:60`, impossible dates. Fractions beyond microseconds are
    truncated in the returned datetime (the original string is what records keep).
    """
    if not isinstance(value, str):
        raise ContractError(path, f"expected RFC 3339 timestamp string, got {type_name(value)}")
    m = _TS_RE.fullmatch(value)
    if not m:
        raise ContractError(path, f"not an RFC 3339 UTC timestamp: {value!r}")
    y, mo, d, h, mi, s, frac = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    try:
        return _dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=_dt.timezone.utc)
    except ValueError as exc:
        raise ContractError(path, f"not a real date-time: {value!r} ({exc})") from None


def format_ts(when: _dt.datetime) -> str:
    """Aware datetime -> `YYYY-MM-DDTHH:MM:SS.ffffffZ` (fixed width, so string order is time order)."""
    if not isinstance(when, _dt.datetime) or when.tzinfo is None or when.utcoffset() is None:
        raise ContractError("", "format_ts needs a timezone-aware datetime")
    return when.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def utc_now() -> str:
    """Current time as an RFC 3339 UTC string, microsecond precision, `Z` suffix."""
    return format_ts(_dt.datetime.now(_dt.timezone.utc))
