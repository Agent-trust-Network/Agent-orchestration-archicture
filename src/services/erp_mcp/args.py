"""Strict validation of tool arguments. Integers only: a float is refused even when integral.

Text (AA-041): the rules are the ERP's own (`services/sor_erp/textrules.py`), so both doors refuse
the same strings. Every string in the arguments, key or value, must be well-formed Unicode with
no surrogate code point and no control character, at most 256 characters; `vendor_id`, `sku`,
`idempotency_key`, `currency` and `po_id` must lie inside their ASCII character sets. A refusal
is `args.invalid`, which the enforcer logs as a deny decision."""
from __future__ import annotations

from typing import Any

from services.sor_erp import textrules

from . import reasons as R

TOOLS = {"po_create": "po.create", "po_submit": "po.submit", "po_cancel": "po.cancel", "po_get": "po.read"}
PO_ID = textrules.PO_ID


def _pattern(name: str) -> str:
    return "^" + textrules.IDENTIFIERS[name].pattern + "$"


_CREATE_FIELDS = {"vendor_id", "currency", "lines", "idempotency_key"}
_LINE_FIELDS = {"sku", "qty", "unit_minor"}
_STAMP_WORDS = ("stamped", "grant", "task", "principal")      # the same words the ERP refuses
MAX_LINES = 200
MAX_QTY = 10 ** 9
MAX_UNIT = 10 ** 12
MAX_TOTAL = 2 ** 53 - 1

_LINE_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["sku", "qty", "unit_minor"],
                "properties": {"sku": {"type": "string", "pattern": _pattern("sku")},
                               "qty": {"type": "integer", "minimum": 1, "maximum": MAX_QTY},
                               "unit_minor": {"type": "integer", "minimum": 0, "maximum": MAX_UNIT,
                                              "description": "Unit price in integer minor units."}}}
_PO_ID_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["po_id"],
                 "properties": {"po_id": {"type": "string", "pattern": _pattern("po_id")}}}
INPUT_SCHEMAS = {
    "po_create": {"type": "object", "additionalProperties": False,
                  "required": ["vendor_id", "currency", "lines", "idempotency_key"],
                  "properties": {"vendor_id": {"type": "string", "pattern": _pattern("vendor_id")},
                                 "currency": {"type": "string", "pattern": _pattern("currency")},
                                 "lines": {"type": "array", "minItems": 1, "maxItems": MAX_LINES, "items": _LINE_SCHEMA},
                                 "idempotency_key": {"type": "string", "pattern": _pattern("idempotency_key")}}},
    "po_submit": _PO_ID_SCHEMA, "po_cancel": _PO_ID_SCHEMA, "po_get": _PO_ID_SCHEMA,
}
DESCRIPTIONS = {
    "po_create": "Create a draft purchase order. Checked as po.create against the caller's grant.",
    "po_submit": "Submit a draft purchase order. Checked as po.submit.",
    "po_cancel": "Cancel a purchase order. Checked as po.cancel.",
    "po_get": "Read a purchase order. Checked as po.read.",
}


class ArgsProblem(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code, self.detail = code, detail


def _stamp_keys(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and any(w in k.lower() for w in _STAMP_WORDS):
                found.append(k)
            found.extend(_stamp_keys(v))
    elif isinstance(obj, list):
        for v in obj:
            found.extend(_stamp_keys(v))
    return found


def _bad(detail: str) -> ArgsProblem:
    return ArgsProblem(R.ARGS_INVALID, detail)


def _int(v: Any, lo: int, hi: int) -> bool:
    return type(v) is int and lo <= v <= hi      # bool and float are not integers here


def parse(tool: str, arguments: Any) -> dict[str, Any]:
    """Returns ``{"po_id": ...}`` or, for po_create, the validated fields plus ``total_minor``.

    Raises ``ArgsProblem``. The detail never echoes argument values, only field names.
    """
    if tool not in TOOLS:
        raise ArgsProblem(R.ARGS_UNKNOWN_TOOL, "unknown tool")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise _bad("arguments must be an object")
    if _stamp_keys(arguments):
        raise ArgsProblem(R.ARGS_STAMP_FIELD_FORBIDDEN,
                          "stamps are set from the validated token, never from arguments")
    problem = textrules.text_problem(arguments)
    if problem is not None:
        raise _bad(problem)
    if tool != "po_create":
        if set(arguments) != {"po_id"}:
            raise _bad("arguments must be exactly {po_id}")
        if not textrules.is_identifier("po_id", arguments["po_id"]):
            raise _bad(textrules.DESCRIPTIONS["po_id"])
        return {"po_id": arguments["po_id"]}
    extra, missing = set(arguments) - _CREATE_FIELDS, _CREATE_FIELDS - set(arguments)
    if extra or missing:
        raise _bad("arguments must be exactly {vendor_id, currency, lines, idempotency_key}")
    vendor_id, currency, key, lines = (arguments[k] for k in ("vendor_id", "currency", "idempotency_key", "lines"))
    for name in ("vendor_id", "currency", "idempotency_key"):
        if not textrules.is_identifier(name, arguments[name]):
            raise _bad(textrules.DESCRIPTIONS[name])
    if not isinstance(lines, list) or not 1 <= len(lines) <= MAX_LINES:
        raise _bad("lines must be a list of 1 to %d items" % MAX_LINES)
    total, clean = 0, []
    for line in lines:
        if not isinstance(line, dict) or set(line) != _LINE_FIELDS:
            raise _bad("each line must be exactly {sku, qty, unit_minor}")
        if not textrules.is_identifier("sku", line["sku"]):
            raise _bad(textrules.DESCRIPTIONS["sku"])
        if not _int(line["qty"], 1, MAX_QTY):
            raise _bad("qty must be a positive integer (no floats)")
        if not _int(line["unit_minor"], 0, MAX_UNIT):
            raise _bad("unit_minor must be a non-negative integer of minor units (no floats)")
        total += line["qty"] * line["unit_minor"]           # integers only
        clean.append({"sku": line["sku"], "qty": line["qty"], "unit_price_minor": line["unit_minor"]})
    if total > MAX_TOTAL:
        raise _bad("order total is too large")
    return {"vendor_id": vendor_id, "currency": currency, "idempotency_key": key, "lines": clean, "total_minor": total}
