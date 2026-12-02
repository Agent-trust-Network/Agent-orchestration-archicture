"""Depth, size and count limits for every JSON value that reaches the verifier from outside
(HTTP sources, CLI files, objects handed over by a source). Nothing here recurses, so a value
nested a few thousand levels is refused instead of ending in RecursionError (review F-06)."""
from __future__ import annotations

from typing import Any

import aa_contracts as aa

DEFAULT_MAX_BYTES = 16_000_000
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_NODES = 500_000

_QUOTE, _BACKSLASH = 0x22, 0x5C
_OPENERS = frozenset(b"[{")
#: every byte that is not a bracket; `bytes.translate(None, _NOT_BRACKETS)` keeps only brackets
_NOT_BRACKETS = bytes(b for b in range(256) if b not in b"[]{}")


class LimitError(ValueError):
    """The value is larger, deeper or has more members than the verifier accepts."""


def scan_depth(text: bytes | str, max_depth: int = DEFAULT_MAX_DEPTH, *, max_bytes: int | None = None) -> None:
    """Bracket depth of JSON text before any parser sees it, strings and escapes understood.

    One pass over the bytes, linear in their number whatever they hold (review 02, R2-09: the
    regular expression this replaces took quadratic time on an unterminated string of escaped
    quotes). Outside a string only brackets and the next quote matter; inside one only the
    closing quote does, and a quote closes the string iff an even number of backslashes stands
    directly before it. Each backslash run is walked once, because the walk stops at the quote
    before it. A string that never closes ends the scan: the parser refuses such text.
    In UTF-8 the bytes of `"`, `\\` and the brackets occur only as those characters.
    `max_bytes`, if given, is checked first."""
    if max_bytes is not None and len(text) > max_bytes:
        raise LimitError(f"input larger than {max_bytes} bytes")
    data = text.encode("utf-8", "replace") if isinstance(text, str) else bytes(text)
    depth, pos, end = 0, 0, len(data)
    find = data.find
    while pos < end:
        quote = find(b'"', pos)
        stop = end if quote < 0 else quote
        if stop > pos:
            for byte in data[pos:stop].translate(None, _NOT_BRACKETS):
                if byte in _OPENERS:
                    depth += 1
                    if depth > max_depth:
                        raise LimitError(f"JSON nested deeper than {max_depth} levels")
                else:
                    depth -= 1
        if quote < 0:
            return
        close = quote
        while True:
            close = find(b'"', close + 1)
            if close < 0:
                return                              # unterminated string: nothing structural follows
            back = close - 1
            while back > quote and data[back] == _BACKSLASH:
                back -= 1
            if (close - 1 - back) % 2 == 0:
                break
        pos = close + 1


def check(value: Any, *, max_depth: int = DEFAULT_MAX_DEPTH, max_nodes: int = DEFAULT_MAX_NODES) -> None:
    """Depth and member count of an already built value (dicts, lists, tuples), iteratively."""
    nodes = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise LimitError(f"more than {max_nodes} JSON values")
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        if depth > max_depth:
            raise LimitError(f"JSON nested deeper than {max_depth} levels")
        stack.extend((child, depth + 1) for child in children)


def parse(data: bytes | str, *, max_bytes: int = DEFAULT_MAX_BYTES, max_depth: int = DEFAULT_MAX_DEPTH,
          max_nodes: int = DEFAULT_MAX_NODES) -> Any:
    """Strict parse (`aa_contracts.parse_json`) inside the limits. Raises LimitError or
    aa.ContractError, both ValueErrors; never RecursionError."""
    if not isinstance(data, (bytes, bytearray, str)):
        raise LimitError("expected bytes or text")
    if len(data) > max_bytes:
        raise LimitError(f"input larger than {max_bytes} bytes")
    try:
        text = data if isinstance(data, str) else bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise aa.ContractError("", "invalid JSON: not UTF-8") from None
    scan_depth(data, max_depth)
    value = aa.parse_json(text)
    check(value, max_depth=max_depth, max_nodes=max_nodes)
    return value
