"""A validator for the subset of JSON Schema 2020-12 that assurance-contracts.schema.json uses.

Supported: type (string or array of strings), enum, required, properties, additionalProperties
(false or a schema), items, minItems, minimum, $ref to #/$defs/<name>, format: date-time.
Ignored annotations: description, default, title, $schema, $id. Any other keyword raises
ContractError, so a schema change that outgrows this validator fails loudly instead of being
silently unenforced.

This is written independently of models.py on purpose: tests/test_agreement.py holds the two
layers against the same fixtures. The only shared code is util.parse_ts (date-time) and
util.ensure_json.
"""
from __future__ import annotations

import functools
import json
import pathlib
from typing import Any

from .errors import ContractError, join, type_name
from .util import ensure_json, parse_ts

SCHEMA_PATH = pathlib.Path(__file__).resolve().parent.parent / "assurance-contracts.schema.json"

_ANNOTATIONS = frozenset({"description", "default", "title", "$schema", "$id", "$defs"})
_KEYWORDS = frozenset({"type", "enum", "required", "properties", "additionalProperties", "items",
                       "minItems", "minimum", "$ref", "format"})
_TYPES = frozenset({"string", "number", "integer", "boolean", "null", "object", "array"})
_REF_PREFIX = "#/$defs/"


@functools.cache
def load_schema() -> dict:
    """The normative schema file, parsed and checked for unsupported keywords. Cached."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    check_schema_supported(schema)
    return schema


def check_schema_supported(schema: Any, path: str = "") -> None:
    """Raise ContractError if the schema uses anything outside the supported subset."""
    if not isinstance(schema, dict):
        raise ContractError(path, "schema must be an object")
    for key in schema:
        if key not in _KEYWORDS and key not in _ANNOTATIONS:
            raise ContractError(join(path, key), f"unsupported schema keyword {key!r}")
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        for t in types:
            if t not in _TYPES:
                raise ContractError(join(path, "type"), f"unsupported type {t!r}")
    if "format" in schema and schema["format"] != "date-time":
        raise ContractError(join(path, "format"), f"unsupported format {schema['format']!r}")
    if "$ref" in schema and not (isinstance(schema["$ref"], str) and schema["$ref"].startswith(_REF_PREFIX)):
        raise ContractError(join(path, "$ref"), f"unsupported $ref {schema['$ref']!r}")
    for key in ("$defs", "properties"):
        for name, sub in schema.get(key, {}).items():
            check_schema_supported(sub, join(join(path, key), name))
    if "items" in schema:
        check_schema_supported(schema["items"], join(path, "items"))
    extra = schema.get("additionalProperties", True)
    if isinstance(extra, dict):
        check_schema_supported(extra, join(path, "additionalProperties"))
    elif not isinstance(extra, bool):
        raise ContractError(join(path, "additionalProperties"), "must be a boolean or a schema")


def validate(instance: Any, def_name: str, schema: dict | None = None) -> None:
    """Validate `instance` against `#/$defs/<def_name>`. Returns None or raises ContractError.

    `schema` defaults to the normative file next to this package.
    """
    if schema is None:
        root = load_schema()
    else:
        root = schema
        check_schema_supported(root)
    defs = root.get("$defs", {})
    if def_name not in defs:
        raise ContractError("", f"unknown $def {def_name!r}")
    ensure_json(instance)
    _check(instance, defs[def_name], defs, "")


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _has_type(v: Any, t: str) -> bool:
    if t == "string":
        return isinstance(v, str)
    if t == "number":
        return _is_number(v)
    if t == "integer":  # JSON Schema: any number with a zero fractional part
        return _is_number(v) and (isinstance(v, int) or v.is_integer())
    if t == "boolean":
        return isinstance(v, bool)
    if t == "null":
        return v is None
    if t == "object":
        return isinstance(v, dict)
    return isinstance(v, list)  # "array"


def _json_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_number(a) and _is_number(b):
        return a == b
    return type(a) is type(b) and a == b


def _check(inst: Any, sch: dict, defs: dict, path: str) -> None:
    if "$ref" in sch:
        name = sch["$ref"][len(_REF_PREFIX):]
        if name not in defs:
            raise ContractError(path, f"unresolvable $ref {sch['$ref']!r}")
        _check(inst, defs[name], defs, path)
    if "type" in sch:
        types = sch["type"] if isinstance(sch["type"], list) else [sch["type"]]
        if not any(_has_type(inst, t) for t in types):
            raise ContractError(path, f"expected {' or '.join(types)}, got {type_name(inst)}")
    if "enum" in sch and not any(_json_equal(inst, e) for e in sch["enum"]):
        raise ContractError(path, f"{inst!r} is not one of {sch['enum']!r}")
    if "minimum" in sch and _is_number(inst) and inst < sch["minimum"]:
        raise ContractError(path, f"{inst!r} is below the minimum {sch['minimum']!r}")
    if sch.get("format") == "date-time" and isinstance(inst, str):
        parse_ts(inst, path)
    if isinstance(inst, dict):
        props = sch.get("properties", {})
        extra = sch.get("additionalProperties", True)
        for key in sorted(inst):
            if key in props:
                continue
            if extra is False:
                raise ContractError(join(path, key), "unknown field")
            if isinstance(extra, dict):
                _check(inst[key], extra, defs, join(path, key))
        for key in sch.get("required", []):
            if key not in inst:
                raise ContractError(join(path, key), "missing required field")
        for key, sub in props.items():
            if key in inst:
                _check(inst[key], sub, defs, join(path, key))
    if isinstance(inst, list):
        if len(inst) < sch.get("minItems", 0):
            raise ContractError(path, f"needs at least {sch['minItems']} item(s), got {len(inst)}")
        if "items" in sch:
            for i, item in enumerate(inst):
                _check(item, sch["items"], defs, join(path, i))
