# contracts

Shared typed records for Agent Assurance (ticket AA-003).

- `assurance-contracts.schema.json` is the **normative** schema (v0.1). Changing it needs the Engineering Lead.
- `aa_contracts/` is the Python package (3.13, standard library only): frozen dataclasses, a schema validator, canonical JSON, hashing, ids, timestamps.
- `fixtures/` holds JSON examples; `tests/` holds the unit tests.

## Use

Put `contracts/` on `sys.path` (or `PYTHONPATH=contracts`) and import `aa_contracts`. Always use that name; importing the same code as `contracts.aa_contracts` gives a second copy of every class.

```python
import aa_contracts as aa

data = aa.parse_json(raw_bytes)                   # strict: no duplicate keys, no NaN
intent = aa.TaskIntent.from_dict(data)            # strict; raises aa.ContractError(path, message)
aa.validate(data, "TaskIntent")                   # same data against the schema file itself
digest = aa.canonical_sha256(intent)              # sha256 of canonical JSON
```

## Tests

From the repository root:

```
python3 -m unittest discover -s contracts/tests -t .
```

## Rules of the dataclass layer

- One frozen dataclass per record `$def`, plus `Retrieval`, `AuthorizationSection`, `ProtocolSection`, `ProtocolCheck`, `OutcomeSection`, `ClaimSection` for the inline objects. `Timestamp` is a validated string, not a class. Enumerations are `enum.StrEnum`.
- `from_dict` rejects unknown fields, missing required fields, wrong types, wrong enum values and bad timestamps with one exception type, `ContractError`. `.path` is a JSON Pointer (`/acceptance_criteria/0/kind`; `""` is the root). Direct construction and `dataclasses.replace` run the same checks.
- Absent optional field: the attribute is `aa.UNSET` and `to_dict` omits it. `None` always means an explicit JSON `null` and is accepted only where the schema allows null, so absent and null round-trip distinctly.
- Schema `default`s are not filled in (round-trip would stop being lossless). Use `Selector.effective_bound_to_grant` (default true) and `DelegationGrant.effective_requires_approval` (default false).
- `bool` is never accepted as a number and a number is never accepted as a boolean.
- `integer` fields accept an integral float (`1.0`) and store an `int`, as JSON Schema defines integer. `number` fields keep what they were given.
- Typed arrays are tuples. Free-form objects are deep-copied plain dicts and must contain only JSON values. They are not deeply immutable.

## Criterion cross-field rules (not in the schema)

The v0.1 schema lists the operand fields of `Criterion` as independent optionals. `Criterion.from_dict` additionally enforces:

| `kind` | must have | may have | must not have |
|---|---|---|---|
| `record_exists`, `record_absent` | | | `field`, `expected`, `expected_count`, `min`, `max`, `allowed` |
| `count_equals` | `expected_count` | | `field`, `expected`, `min`, `max`, `allowed` |
| `field_equals` | `field`, `expected` (an explicit `null` counts as present) | | `expected_count`, `min`, `max`, `allowed` |
| `field_in_range` | `field`, and at least one of `min` / `max` | `min`, `max` | `expected`, `expected_count`, `allowed` |
| `field_in_set` | `field`, non-empty `allowed` | | `expected`, `expected_count`, `min`, `max` |

Also: when `field_in_range` has both bounds, `min` must not exceed `max`. `description` is allowed on every kind.

The "must not have" column and `min <= max` go beyond the minimum the ticket asked for; they are there so an operand that would be silently ignored is refused instead.

## Where the two layers deliberately differ

`tests/test_agreement.py` requires the dataclasses and the schema validator to agree on every file in `fixtures/valid` (both accept, round-trip is exact) and `fixtures/invalid` (both reject). `fixtures/dataclass_only_invalid` pins the only known differences, where the schema accepts and the dataclasses reject:

1. The Criterion cross-field rules above.
2. `AssuranceReport.protocol.checks[]`: the schema does not set `additionalProperties: false` on the item object; `ProtocolCheck` rejects unknown fields anyway.

The same test file also compares field names, required sets and enum values of every dataclass with the schema, independent of fixtures.

## Schema validator

`validate(instance, def_name, schema=None)` checks against `#/$defs/<def_name>` of the schema file. Supported keywords: `type` (including arrays), `enum`, `required`, `properties`, `additionalProperties` (false or a schema), `items`, `minItems`, `minimum`, `$ref` to `#/$defs/...`, `format: date-time`. `description`, `default`, `title`, `$schema`, `$id` are ignored. Any other keyword raises `ContractError`, so the schema cannot outgrow the validator unnoticed. It is not a general JSON Schema implementation.

## Timestamps

`parse_ts` accepts `YYYY-MM-DDTHH:MM:SS[.fraction]` followed by `Z` or `+00:00`, and returns an aware UTC `datetime`. Other offsets are rejected because the schema says timestamps are UTC; a generic JSON Schema validator would accept them under `format: date-time`. Also rejected: lower-case `t`/`z`, `-00:00`, leap second `:60`. Records keep the original string. `utc_now()` and `format_ts(dt)` return fixed-width `...ss.ffffffZ` strings, so those sort lexically in time order; timestamps from other writers may not.

## Canonical JSON and numbers

`canonical_json(obj, *, allow_fractional=False) -> bytes`:

- keys sorted by Unicode code point, separators `,` and `:` with no whitespace, UTF-8 output with non-ASCII characters written literally;
- integers stay integers; an integral float is written as an integer, so `500` and `500.0` produce the same bytes;
- a non-integral float raises `ContractError` by default. Decision: hashed content should carry amounts as integer minor units or decimal strings. `allow_fractional=True` writes Python's shortest round-trip form; that is stable across CPython runs but is not guaranteed to match other languages' number formatting;
- `NaN`, `Infinity`, non-string keys, non-JSON types and lone surrogates always raise.

This is not RFC 8785 (JCS): key order differs for characters outside the Basic Multilingual Plane and number formatting differs for fractional values.

`normalize_numbers(obj)` returns a copy with every integral float turned into an int. Call it on anything that arrived over A2A, where protobuf `Struct` turns every number into a double.

Other helpers: `sha256_hex(bytes)`, `canonical_sha256(obj)`, `new_id(prefix)` (`<prefix>-<32 hex>`), `parse_json` (rejects duplicate keys and NaN), `ensure_json`.
