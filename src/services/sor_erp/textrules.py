"""Text rules of the write API (AA-041, review R3-03). One definition, used by both doors: the
ERP write API (server.py) and the enforcement point's argument validation
(services/erp_mcp/args.py imports this module).

Every string that reaches a write, key or value, at any depth, must be

  * a well-formed sequence of Unicode scalar values: no surrogate code point (U+D800 to U+DFFF).
    JSON can spell a lone surrogate (``"\\ud800"``); such a string cannot be encoded as UTF-8 and
    a reader that hashes or re-serialises records cannot process it;
  * free of control characters: C0 (U+0000 to U+001F), DEL (U+007F) and C1 (U+0080 to U+009F);
  * at most ``MAX_STRING`` characters.

The identifiers have a conservative ASCII character set each, checked with ``fullmatch`` (so a
trailing newline is not accepted, which ``re.match`` with ``$`` would):

  vendor_id        [A-Za-z0-9][A-Za-z0-9._-]{0,63}     1 to 64, starts with a letter or digit
  sku              [A-Za-z0-9][A-Za-z0-9._-]{0,63}     1 to 64, starts with a letter or digit
  idempotency_key  [A-Za-z0-9][A-Za-z0-9._:-]{0,127}   1 to 128, starts with a letter or digit
  currency         [A-Z]{3}
  po_id            [A-Za-z0-9-]{1,64}

No field of the write API is free text, so nothing outside ASCII is ever stored.
Standard library only.
"""
from __future__ import annotations

import re
from typing import Any

MAX_STRING = 256
#: a body nested deeper than this is refused before it is walked
MAX_DEPTH = 8

VENDOR_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SKU = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
CURRENCY = re.compile(r"[A-Z]{3}")
PO_ID = re.compile(r"[A-Za-z0-9-]{1,64}")

IDENTIFIERS = {"vendor_id": VENDOR_ID, "sku": SKU, "idempotency_key": IDEMPOTENCY_KEY, "currency": CURRENCY,
               "po_id": PO_ID}
DESCRIPTIONS = {
    "vendor_id": "vendor_id must be 1 to 64 of A-Z a-z 0-9 . _ - and start with a letter or digit",
    "sku": "sku must be 1 to 64 of A-Z a-z 0-9 . _ - and start with a letter or digit",
    "idempotency_key": "idempotency_key must be 1 to 128 of A-Z a-z 0-9 . _ : - and start with a letter or digit",
    "currency": "currency must be three capital letters",
    "po_id": "po_id must be 1 to 64 letters, digits or hyphens",
}


def string_problem(text: str) -> str | None:
    """Why one string is not acceptable anywhere in a write, or None. Never echoes the string."""
    if len(text) > MAX_STRING:
        return "a string is longer than %d characters" % MAX_STRING
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            return "a string is not well-formed Unicode (surrogate code point)"
        if cp < 0x20 or 0x7F <= cp <= 0x9F:
            return "a string holds a control character"
    return None


def text_problem(value: Any) -> str | None:
    """The first unacceptable string (key or value) anywhere in a parsed JSON body, or None.
    Iterative: a deeply nested body is refused, not followed."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, str):
            problem = string_problem(item)
            if problem is not None:
                return problem
        elif isinstance(item, dict):
            if depth > MAX_DEPTH:
                return "the body is nested too deeply"
            for k, v in item.items():
                if isinstance(k, str):
                    problem = string_problem(k)
                    if problem is not None:
                        return problem
                stack.append((v, depth + 1))
        elif isinstance(item, (list, tuple)):
            if depth > MAX_DEPTH:
                return "the body is nested too deeply"
            stack.extend((v, depth + 1) for v in item)
    return None


def is_identifier(name: str, value: Any) -> bool:
    """`value` is a string inside the character set and length of the identifier `name`."""
    return isinstance(value, str) and IDENTIFIERS[name].fullmatch(value) is not None


def create_problem(body: Any) -> str | None:
    """Why the text of a create request is refused, or None: any string against the general rule,
    then vendor_id, currency, idempotency_key and every line's sku against their sets. Fields
    that are absent or not strings are left to the caller's own shape checks."""
    problem = text_problem(body)
    if problem is not None:
        return problem
    if not isinstance(body, dict):
        return None
    for name in ("vendor_id", "currency", "idempotency_key"):
        if isinstance(body.get(name), str) and not is_identifier(name, body[name]):
            return DESCRIPTIONS[name]
    lines = body.get("lines")
    if isinstance(lines, list):
        for line in lines:
            if isinstance(line, dict) and isinstance(line.get("sku"), str) and not is_identifier("sku", line["sku"]):
                return DESCRIPTIONS["sku"]
    return None
