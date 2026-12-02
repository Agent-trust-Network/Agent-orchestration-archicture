"""Evidence collection: the only place a source is called. Every fetch becomes an EvidenceItem,
whether it worked or not, and anything short of a well-formed complete read is marked
`complete=false` with a failure class.

Unreadable records (AA-041, review R3-03). A record of a system of record that cannot be
canonicalised (a string with a lone surrogate, a fractional number, a key that is not a string)
does not make the read malformed. It is quarantined:

  * it is not among `Collected.records`, the records the rules evaluate;
  * it is kept as an `Unreadable`: its top-level fields that can be canonicalised (`readable`),
    the names of those that cannot (`lost`), and how many of its keys cannot be read at all.
    The outcome and authorization rules decide from those whether the record can matter;
  * in the EvidenceItem it is replaced, in place, by a marker object
    `{"aa_unreadable_record": {"reason", "primary_key": {"field", "value"} | null,
    "readable_fields": {..}, "unreadable_fields": [names], "unreadable_field_names": n}}`,
    and `content_sha256` is, as for every item, the hash of the canonical JSON of `records` as the
    item carries them: readable records as read, markers where the unreadable ones stood.

Reads of the authorization server and of the enforcement point are not treated this way: one
grant or decision that cannot be read still makes that read malformed."""
from __future__ import annotations

import copy
import threading
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping

import aa_contracts as aa

from . import jsonlimits
from .compare import OTHER, kind_of, typed_equal
from .sources import SourceResult, schema_of

FAIL_ERROR, FAIL_INCOMPLETE, FAIL_MALFORMED, FAIL_TIMEOUT = "error", "incomplete", "malformed", "timeout"
#: the source itself said its answer is cut short; nothing failed (e2e F-08)
FAIL_TRUNCATED = "truncated"


#: the one key of the object that stands for an unreadable record in an EvidenceItem
UNREADABLE_MARKER = "aa_unreadable_record"


def _ascii(text: Any, limit: int = 200) -> str:
    return str(text).encode("ascii", "backslashreplace").decode("ascii")[:limit]


@dataclass(frozen=True)
class Unreadable:
    """A record the verifier cannot canonicalise, as far as it can be read."""
    position: int                      # where it stood in the source's answer
    reason: str
    readable: Mapping[str, Any]        # top-level fields whose value can be canonicalised
    lost: frozenset                    # names of the top-level fields whose value cannot
    lost_names: int = 0                # top-level keys that cannot themselves be read

    def known(self, name: str) -> bool:
        """The field's value (or its absence) is known: it is not one of the unreadable ones.
        A key that cannot be read is never one a criterion or a stamp names."""
        return name not in self.lost

    def selects(self, match: Mapping[str, Any]) -> bool | None:
        """Does the record pass `match`? True: every key is readable and equal. False: a readable
        key differs or is absent. None: nothing readable differs, but a key is unreadable."""
        unknown = False
        for k, v in match.items():
            if k in self.lost:
                unknown = True
            elif k not in self.readable or not typed_equal(self.readable[k], v):
                return False
        return None if unknown else True

    def key(self, name: str | None) -> Any:
        """The record's primary key if it is a readable scalar, else None."""
        if name is None or name not in self.readable or kind_of(self.readable[name]) in (OTHER, "null"):
            return None
        return self.readable[name]

    def marker(self, key: str | None) -> dict:
        ident = self.key(key)
        return {UNREADABLE_MARKER: {
            "reason": self.reason,
            "primary_key": None if ident is None else {"field": key, "value": ident},
            "readable_fields": dict(self.readable), "unreadable_fields": sorted(self.lost),
            "unreadable_field_names": self.lost_names}}


def _canonical(value: Any) -> Any:
    """A deep copy of a JSON value that canonicalises, or ContractError."""
    clean = aa.ensure_json(value)
    aa.canonical_json(clean)
    return clean


def _quarantine(position: int, record: dict, why: str) -> Unreadable:
    readable: dict[str, Any] = {}
    lost: set[str] = set()
    lost_names = 0
    for k, v in record.items():
        try:
            name = _canonical(k)
            if type(name) is not str:
                raise aa.ContractError("", "key is not a string")
        except aa.ContractError:
            lost_names += 1
            continue
        try:
            readable[name] = _canonical(v)
        except aa.ContractError:
            lost.add(name)
    return Unreadable(position=position, reason=_ascii(why), readable=MappingProxyType(readable),
                      lost=frozenset(lost), lost_names=lost_names)


@dataclass(frozen=True)
class Collected:
    item: aa.EvidenceItem
    as_of: str | None            # the source's snapshot time; None unless the read is usable
    snapshot_version: int | None
    failure: str | None          # None means: well-formed, complete, with a valid as_of
    #: the read was given up only because it would hold more than one read may (AA-035)
    over_budget: bool = False
    #: the read is whole, but the source's snapshot moved between its pages (`consistency: monotone`)
    snapshot_moved: bool = False
    #: the records the rules evaluate: every record of the answer that can be canonicalised
    records: tuple = ()
    #: the records of the answer that cannot (system-of-record reads only, AA-041)
    unreadable: tuple = ()

    @property
    def ok(self) -> bool:
        return self.failure is None

    @property
    def evidence_id(self) -> str:
        return self.item.evidence_id


def _call_with_timeout(source: Any, query: dict, timeout_s: float) -> tuple[str, Any]:
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = source.fetch(query)
        except BaseException as exc:   # contained on purpose: a source must never break the verifier
            box["raised"] = type(exc).__name__

    t = threading.Thread(target=run, name="aa-verifier-fetch", daemon=True)
    t.start()
    t.join(timeout_s)
    if t.is_alive():
        return "timeout", None
    if "raised" in box:
        return "raised", box["raised"]
    return "value", box.get("value")


def _judge_flagged(kind: str, value: Any, timeout_s: float, quarantine: bool = False
                   ) -> tuple[list, str | None, str | None, str | None, str, Any, bool]:
    """-> (records, failure, error text, as_of, method, snapshot_version, over_budget).
    With `quarantine`, a record that cannot be canonicalised is an `Unreadable` in `records`
    instead of a reason to call the whole read malformed."""
    out = _judge_inner(kind, value, timeout_s, quarantine)
    failure, error = out[1], out[2]
    over = failure is not None and (
        (failure == FAIL_MALFORMED and isinstance(error, str) and error.startswith(_OVER_LIMITS))
        or (isinstance(value, SourceResult) and value.over_budget is True and value.complete is False
            and failure in (FAIL_ERROR, FAIL_INCOMPLETE)))
    return out + (over,)


_OVER_LIMITS = "malformed: records exceed the verifier's limits (more than"


def _judge_inner(kind: str, value: Any, timeout_s: float, quarantine: bool = False
                 ) -> tuple[list, str | None, str | None, str | None, str, Any]:
    if kind == "timeout":
        return [], FAIL_TIMEOUT, f"source did not answer within {timeout_s:g}s", None, "fetch", None
    if kind == "raised":
        return [], FAIL_ERROR, f"source raised {value}", None, "fetch", None
    if not isinstance(value, SourceResult):
        return [], FAIL_MALFORMED, "malformed: result is not a SourceResult", None, "fetch", None
    method = value.method if isinstance(value.method, str) and value.method else "fetch"

    def bad(why: str, records: list[dict] | None = None):
        return records or [], FAIL_MALFORMED, f"malformed: {why}", None, method, None

    raw = value.records
    if not isinstance(raw, (list, tuple)) or not all(isinstance(r, dict) for r in raw):
        return bad("records is not an array of objects")
    try:
        jsonlimits.check(raw)
    except jsonlimits.LimitError as exc:
        return bad(f"records exceed the verifier's limits ({exc})")
    records: list = []
    for position, r in enumerate(raw):
        try:
            records.append(_canonical(r))
        except aa.ContractError as exc:
            if not quarantine:
                return bad(f"records are not canonical JSON values ({exc.message})")
            records.append(_quarantine(position, r, exc.message))
    if type(value.complete) is not bool:
        return bad("complete is not a boolean", records)
    if value.error is not None and not isinstance(value.error, str):
        return bad("error is neither null nor a string", records)
    if value.complete and value.error is not None:
        return bad("source reported complete together with an error", records)
    as_of = None
    if value.as_of is not None:
        try:
            aa.parse_ts(value.as_of)
            as_of = str(value.as_of)
        except aa.ContractError:
            if value.complete:
                return bad("as_of is not an RFC 3339 UTC timestamp", records)
    if value.complete and as_of is None:
        return bad("complete read without as_of", records)
    version = value.snapshot_version if type(value.snapshot_version) is int else None
    if not value.complete:
        if value.truncated is True:
            return records, FAIL_TRUNCATED, (value.error or "the source reported a truncated answer")[:500], \
                as_of, method, version
        if value.error is not None:
            return records, FAIL_ERROR, value.error[:500], as_of, method, version
        return records, FAIL_INCOMPLETE, None, as_of, method, version
    return records, None, None, as_of, method, version


def primary_key(source: Any, collection: Any, overrides: Mapping[str, str]) -> str | None:
    """Configured key for the collection, else the one the source declares, else None (the
    whole record is then its own identity)."""
    if isinstance(collection, str):
        if collection in overrides:
            return overrides[collection]
        schema = schema_of(source, collection)
        if schema is not None:
            return schema.primary_key
    return None


def repeated_identity(records: list, key: str | None) -> str | None:
    """A record identity that occurs twice in one read, or a record without its key, makes the
    read malformed: it is never counted twice (review F-07). An unreadable record takes part with
    its primary key if that is readable, and not at all otherwise."""
    seen: set[Any] = set()
    for i, rec in enumerate(records):
        if isinstance(rec, Unreadable):
            value = rec.key(key)
            if value is None:
                continue
            ident: Any = (kind_of(value), aa.normalize_numbers(value))
            shown = f"primary key {key}={_ascii(value, 60)!r} occurs more than once"
        elif key is None:
            ident = aa.canonical_json(rec)
            shown = f"record {i + 1} is identical to an earlier record"
        else:
            value = rec.get(key)
            if key not in rec or kind_of(value) in (OTHER, "null"):
                return f"record {i + 1} has no usable primary key {key}"
            ident = (kind_of(value), aa.normalize_numbers(value))
            shown = f"primary key {key}={str(value)[:60]!r} occurs more than once"
        if ident in seen:
            return shown
        seen.add(ident)
    return None


class Collector:
    """Fetches with the verifier's own identity, once per (source, query), and keeps every result."""

    def __init__(self, task_id: str, verifier: aa.Principal, sources: Mapping[str, Any], timeout_s: float,
                 primary_keys: Mapping[str, str] | None = None) -> None:
        self._task_id = task_id
        self._verifier = verifier
        self._sources = sources
        self._timeout_s = timeout_s
        self._primary_keys = dict(primary_keys or {})
        self._cache: dict[tuple[str, bytes], Collected] = {}
        self._order: list[Collected] = []

    def new_round(self) -> None:
        """Forget what was read, so that every read is made again (AA-042: the grant tree changed
        while the verifier was collecting). The items already collected stay in `collected`."""
        self._cache.clear()

    def fetch(self, source_id: str, query: dict, check: Callable[[list[dict]], str | None] | None = None,
              *, fresh: bool = False) -> Collected:
        """`check(records)` is an extra shape rule for this kind of read; a string it returns makes
        a read that is otherwise whole malformed. System-of-record reads always get the
        repeated-identity rule. `fresh`: ask the source again even if this was asked before."""
        key = (source_id, aa.canonical_json(query))
        hit = self._cache.get(key)
        if hit is not None and not fresh:
            return hit
        source = self._sources[source_id]
        kind, value = _call_with_timeout(source, copy.deepcopy(query), self._timeout_s)
        sor = source.source_class is aa.EvidenceSourceClass.SYSTEM_OF_RECORD
        pk = None
        try:
            pk = primary_key(source, query.get("collection"), self._primary_keys) if sor else None
            records, failure, error, as_of, method, version, over = _judge_flagged(kind, value, self._timeout_s,
                                                                                    quarantine=sor)
            if failure is None:
                problem = None
                if sor:
                    problem = repeated_identity(records, pk)
                if problem is None and check is not None:
                    problem = check(records)
                if problem is not None:
                    failure, error = FAIL_MALFORMED, f"malformed: {problem}"[:500]
        except Exception as exc:                 # noqa: BLE001  whatever the answer was, it is not usable
            records, failure, error, as_of, method, version, over = \
                [], FAIL_MALFORMED, f"malformed: {type(exc).__name__} while checking the answer", None, "fetch", None, False
        readable = [r for r in records if not isinstance(r, Unreadable)]
        unreadable = tuple(r for r in records if isinstance(r, Unreadable))
        try:
            # what the item carries: readable records as read, a marker where an unreadable one stood
            records = [r.marker(pk) if isinstance(r, Unreadable) else r for r in records]
            digest = aa.canonical_sha256(records)
        except aa.ContractError:      # cannot happen after _judge; kept so a hash is never guessed
            records, readable, unreadable = [], [], ()
            failure, error = FAIL_MALFORMED, "malformed: records cannot be hashed"
            digest = aa.canonical_sha256(records)
        item = aa.EvidenceItem(
            evidence_id=aa.new_id("ev"), task_id=self._task_id, source_id=source_id,
            source_class=source.source_class, retrieved_by=self._verifier, retrieved_at=aa.utc_now(),
            retrieval=aa.Retrieval(method=method, query=query, complete=failure is None, error=error),
            records=records, content_sha256=digest)
        moved = failure is None and isinstance(value, SourceResult) and value.snapshot_moved is True
        got = Collected(item=item, as_of=as_of if failure is None else None, snapshot_version=version,
                        failure=failure, over_budget=bool(over and failure is not None), snapshot_moved=moved,
                        records=tuple(readable), unreadable=unreadable)
        self._cache[key] = got
        self._order.append(got)
        return got

    @property
    def collected(self) -> tuple[Collected, ...]:
        return tuple(self._order)
