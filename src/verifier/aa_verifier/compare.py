"""Typed comparison. Exact equality, no coercion, no patterns.

Value kinds: null, boolean, string, number, other (objects and arrays). Two values are equal
only if they have the same kind and the same value. Numbers are compared after
`aa_contracts.normalize_numbers`, so 450 equals 450.0, but "450" never equals 450 and a boolean
is never a number."""
from __future__ import annotations

from typing import Any

import aa_contracts as aa

NULL, BOOLEAN, STRING, NUMBER, OTHER = "null", "boolean", "string", "number", "other"


def kind_of(value: Any) -> str:
    if value is None:
        return NULL
    if isinstance(value, bool):
        return BOOLEAN
    if isinstance(value, str):
        return STRING
    if isinstance(value, (int, float)):
        return NUMBER
    return OTHER


def typed_equal(a: Any, b: Any) -> bool:
    ka, kb = kind_of(a), kind_of(b)
    if ka != kb or ka == OTHER:
        return False
    if ka == NUMBER:
        return aa.normalize_numbers(a) == aa.normalize_numbers(b)
    return a == b


def selected(record: dict, match: dict) -> bool:
    """Every key of `match` is present in the record with a typed-equal value. An absent key
    does not match null."""
    return all(k in record and typed_equal(record[k], v) for k, v in match.items())


def show(value: Any) -> Any:
    """A scalar as itself; anything else as its kind name (record content is data, kept small)."""
    return value if kind_of(value) != OTHER else f"<{type(value).__name__}>"
