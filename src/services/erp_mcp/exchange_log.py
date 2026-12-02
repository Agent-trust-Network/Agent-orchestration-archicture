"""MCP exchange observations (AA-020, redesigned in AA-045): what the enforcement point saw of
every HTTP request to its MCP listener, whether or not a decision was made for it.

Served read-only by the audit listener (`decision_log.py`): `GET /audit/mcp-exchanges` and
`GET /audit/mcp-unattributed`. A record says how a request was made, never what it carried: no
token (an 8-hex fingerprint, the same one the decision log has), no tool arguments, no response
body.

Two stores that share no bound (review R4-01: one ring for everything let 10,001 requests without
a token end every task's protocol conclusion until restart).

ATTRIBUTED: a request whose bearer token the authorization server resolved to a grant and a task.
Resolved either by the tool handler (`task_attribution: "grant"`), or, for every other request
that carries a bearer token (discovery, `tools/list`, `initialize`, a tool call the SDK refused
before the handler ran), by asking the authorization server when the record is written
(`"introspection"`; `"token_fingerprint"` when the answer was already held for that token,
compared by the token's full SHA-256, which is never served). Kept per task:

  * per task at most `per_task_cap` records (default 200; the honest worker leaves 3). Beyond
    it the task's further records are counted and not kept: the FIRST `per_task_cap` stay, so a
    task cannot push its own early requests out. Only that task's reads then say
    `complete: false` (`task.dropped: n`).
  * at most `max_tasks` tasks (default 10,000). When one more arrives, the task whose LAST
    request is oldest is evicted whole. The enforcement point does not know when a task ends, so
    "oldest completed" is approximated by "least recently active". A read for an evicted task
    answers `complete: false`, `task.state: "evicted"`, never an empty complete list. The ids of
    evicted tasks are remembered (`tombstones`, default 100,000, as SHA-256). Once a tombstone
    itself had to be forgotten, a read for a task the log does not know answers `complete:
    false`, `task.state: "unknown_possibly_evicted"`, unless the reader passes `since` (the time
    before which the task cannot have made a request) and that is later than the last request
    of every forgotten task: then it is `"not_seen"` and complete.
  * nothing unattributed and no other task's requests can evict or fill a task's records;
    another task can only cause the eviction above, by being one of `max_tasks` more recently
    active tasks.

  Worst case kept: `max_tasks` x `per_task_cap` records (2,000,000 at the defaults, which takes
  10,000 tasks with valid grants making 200 requests each).

UNATTRIBUTED: everything else. Never kept one by one beyond a small ring:

  * counters: total, by reason (`no_token`, `malformed_authorization`, `bearer_refused`: a
    bearer value that cannot be a token, refused with 401 before anything else ran (AA-049),
    `unknown_token`, `introspection_refused`: the authorization server answered 4xx,
    `token_not_resolved`: it did not answer), by `MCP-Protocol-Version`
    header (at most 16 distinct values, then `(other)`), and by minute (at most `minutes`
    buckets, default 1,440; older buckets are folded into one figure);
  * `sample`: the newest `sample` records (default 64), as observations with `task_id: ""`.

  Counters are information only: nothing in them is ever held against a task (AA-049, review
  R5-01: one tokenless request with a 12,000-byte bearer value used to switch every task's MCP
  checks off for that minute).

BEARER SHAPE (AA-049). A bearer value is introspected only if it is at most MAX_BEARER_CHARS (512)
characters of RFC 6750 `b64token` (`[A-Za-z0-9-._~+/]+=*`). The authorization server issues 43
characters (`secrets.token_urlsafe(32)`); anything else is answered 401 here, counted
`bearer_refused`, and never reaches the MCP application, the tool handler or the authorization
server (R5-09: each introspection of a made-up value cost the authorization server one audit
event kept for ever). A well-formed value the authorization server does not know is asked about
once: the answer is remembered (`known_tokens` entries, by SHA-256).

WAITING FOR A TOKEN (AA-049). A request whose well-formed token the authorization server could not
be asked about (`token_not_resolved`) is counted, and also kept, by the token's SHA-256, in a
bounded table (`pending_tokens` tokens x `pending_per_token` requests). When that token is later
resolved (a tool handler's decision, or a later introspection), its waiting requests move into
that task's records (`task_attribution: "introspection_deferred"`) and into no other. What the
table had to drop is counted (`pending_dropped`) and is in no task's records.

A TASK'S OWN OVERFLOW (AA-050, review R5-03). Over `per_task_cap`, a task keeps its earliest
(`per_task_cap` - `per_task_cap` // 2) and its latest (`per_task_cap` // 2) records, and, besides
them, up to `per_task_cap` records that would fail a protocol check: no HTTP status; answered
(2xx) under another MCP version than `revision` (header or body); a tool call without the
`Mcp-Method` or `Mcp-Name` header, or answered without a decision; and the first record of every
distinct (principal, header version, body version). A failing record is never dropped to make
room for a passing one. The read still says `complete: false`; the verifier holds what failed
against the task and only a pass needs the read whole.

    data = {pep_id, seq, http_method, http_status, protocol_version, protocol_version_body,
            method, tool, mcp_method_header, mcp_name_header, bearer_presented, token_fp,
            decision_id, grant_id, principal_id, task_known, task_attribution}

`http_status` is the status of the answer whatever protocol version answered it (R4-04: a status
that was not a plain `int` used to be stored as null). `protocol_version` is the
`MCP-Protocol-Version` request header; `protocol_version_body` is
`params._meta."io.modelcontextprotocol/protocolVersion"` or, for `initialize`,
`params.protocolVersion`. `method` and `tool` are read from the JSON-RPC body (the header value
when the body cannot be read).
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import threading
from collections import OrderedDict, deque
from typing import Any, Callable

import aa_contracts as aa
import anyio

from .clients import Refused

MAX_BODY_BYTES = 65_536          # how much of a request body is looked at for method, tool and version
MAX_NAME = 64
SCOPE_KEY = "aa.exchange"        # ASGI scope key under which the tool handler finds its request's holder
META_VERSION = "io.modelcontextprotocol/protocolVersion"
MAX_VERSIONS = 16
NO_VERSION, OTHER_VERSION = "(none)", "(other)"

NO_TOKEN, MALFORMED, UNKNOWN_TOKEN, NOT_RESOLVED = "no_token", "malformed_authorization", "unknown_token", \
    "token_not_resolved"
BEARER_REFUSED, REFUSED = "bearer_refused", "introspection_refused"           # AA-049
REASONS = (NO_TOKEN, MALFORMED, UNKNOWN_TOKEN, NOT_RESOLVED, BEARER_REFUSED, REFUSED)
MCP_REVISION = "2026-07-28"
MAX_BEARER_CHARS = 512
_B64TOKEN = re.compile(r"[A-Za-z0-9\-._~+/]+=*")
DEFERRED = "introspection_deferred"


def bearer_well_formed(value) -> bool:
    """AA-049: whether a bearer value can be a token at all: 1 to MAX_BEARER_CHARS characters of
    RFC 6750 b64token. Nothing else is sent to the authorization server."""
    return isinstance(value, str) and 0 < len(value) <= MAX_BEARER_CHARS and _B64TOKEN.fullmatch(value) is not None
TRACKED, NOT_SEEN, EVICTED, POSSIBLY_EVICTED = "tracked", "not_seen", "evicted", "unknown_possibly_evicted"

_DATA_KEYS = ("seq", "http_method", "http_status", "protocol_version", "protocol_version_body", "method", "tool",
              "mcp_method_header", "mcp_name_header", "bearer_presented", "token_fp", "decision_id")


def _name(value: Any) -> str | None:
    """A short printable ASCII string, or None. Whatever a client sent, nothing else is stored."""
    if not isinstance(value, str) or not value:
        return None
    if len(value) > MAX_NAME or not value.isascii() or not value.isprintable():
        return "(unprintable or over %d characters)" % MAX_NAME
    return value


def _minute(at: str) -> str:
    return at[:16] + ":00Z"


class _Task:
    """AA-050: the earliest records, the latest records and the failing ones in between."""
    __slots__ = ("head", "tail", "flagged", "dropped", "last_at", "seen")

    def __init__(self) -> None:
        self.head: list[dict[str, Any]] = []
        self.tail: deque[dict[str, Any]] = deque()
        self.flagged: list[dict[str, Any]] = []
        self.dropped = 0
        self.last_at = ""
        self.seen: set[tuple] = set()

    @property
    def entries(self) -> list[dict[str, Any]]:
        return sorted(self.head + self.flagged + list(self.tail), key=lambda e: e["seq"])

    def __len__(self) -> int:
        return len(self.head) + len(self.flagged) + len(self.tail)


class _Counts:
    __slots__ = ("total", "by_reason", "by_version")

    def __init__(self) -> None:
        self.total = 0
        self.by_reason: dict[str, int] = {}
        self.by_version: dict[str, int] = {}

    def add(self, reason: str, version: str) -> None:
        self.total += 1
        self.by_reason[reason] = self.by_reason.get(reason, 0) + 1
        if version not in self.by_version and len(self.by_version) >= MAX_VERSIONS:
            version = OTHER_VERSION
        self.by_version[version] = self.by_version.get(version, 0) + 1

    def merge(self, other: "_Counts") -> None:
        self.total += other.total
        for k, v in other.by_reason.items():
            self.by_reason[k] = self.by_reason.get(k, 0) + v
        for k, v in other.by_version.items():
            if k not in self.by_version and len(self.by_version) >= MAX_VERSIONS:
                k = OTHER_VERSION
            self.by_version[k] = self.by_version.get(k, 0) + v

    def to_dict(self) -> dict[str, Any]:
        return {"total": self.total, "by_reason": dict(self.by_reason), "by_version": dict(self.by_version)}


class ExchangeLog:
    DEFAULT_PER_TASK_CAP = 200
    DEFAULT_MAX_TASKS = 10_000
    DEFAULT_SAMPLE = 64
    DEFAULT_MINUTES = 1_440
    DEFAULT_TOMBSTONES = 100_000
    DEFAULT_KNOWN_TOKENS = 10_000
    DEFAULT_PENDING_TOKENS = 1_000
    DEFAULT_PENDING_PER_TOKEN = 32

    def __init__(self, pep_id: str, *, per_task_cap: int = DEFAULT_PER_TASK_CAP, max_tasks: int = DEFAULT_MAX_TASKS,
                 sample: int = DEFAULT_SAMPLE, minutes: int = DEFAULT_MINUTES, tombstones: int = DEFAULT_TOMBSTONES,
                 known_tokens: int = DEFAULT_KNOWN_TOKENS, pending_tokens: int = DEFAULT_PENDING_TOKENS,
                 pending_per_token: int = DEFAULT_PENDING_PER_TOKEN, revision: str = MCP_REVISION):
        for name, n in (("per_task_cap", per_task_cap), ("max_tasks", max_tasks), ("sample", sample),
                        ("minutes", minutes), ("tombstones", tombstones), ("known_tokens", known_tokens),
                        ("pending_tokens", pending_tokens), ("pending_per_token", pending_per_token)):
            if type(n) is not int or n < 1:
                raise ValueError("%s must be a positive integer" % name)
        self.pep_id = pep_id
        self.per_task_cap, self.max_tasks = per_task_cap, max_tasks
        self._tail_n = per_task_cap // 2
        self._head_n = per_task_cap - self._tail_n
        self.revision = revision
        self._tasks: OrderedDict[str, _Task] = OrderedDict()          # least recently active first
        self._tombstones: OrderedDict[str, str] = OrderedDict()       # sha256(task id) -> its last request's time
        self._max_tombstones = tombstones
        self._forgotten = 0                                           # tombstones that had to be forgotten
        self._forgotten_until = ""                                    # the latest last-request time among them
        self._evicted_tasks = 0
        self._known: OrderedDict[str, tuple[str, str | None, str | None]] = OrderedDict()   # token sha256 -> task, grant, principal
        self._max_known = known_tokens
        self._unknown: OrderedDict[str, None] = OrderedDict()                # token sha256 the server does not know
        self._pending: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()  # token sha256 -> requests waiting for it
        self._max_pending, self._max_pending_each = pending_tokens, pending_per_token
        self._pending_entries = self._pending_dropped = 0
        self._totals = _Counts()
        self._minutes: OrderedDict[str, _Counts] = OrderedDict()
        self._max_minutes = minutes
        self._folded = _Counts()                                      # minutes older than the ones kept
        self._folded_until = ""                                       # the newest minute folded
        self._sample: deque[dict[str, Any]] = deque(maxlen=sample)
        self._seq = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ tokens
    def learn(self, token_key: str | None, task_id: Any, grant_id: Any, principal_id: Any = None) -> None:
        """The authorization server resolved this token to this grant, task and principal. Only a
        cache: forgetting an entry costs one more question to the authorization server."""
        if not token_key or not isinstance(task_id, str) or not task_id:
            return
        with self._lock:
            got = (task_id, grant_id if isinstance(grant_id, str) else None,
                   principal_id if isinstance(principal_id, str) else None)
            self._known[token_key] = got
            self._known.move_to_end(token_key)
            while len(self._known) > self._max_known:
                self._known.popitem(last=False)
            # AA-049: requests that waited for this token belong to this task, and to no other
            waiting = self._pending.pop(token_key, None) or []
            self._pending_entries -= len(waiting)
            for e in waiting:
                e.update(task_id=got[0], grant_id=got[1], principal_id=got[2], attribution=DEFERRED)
                self._append_task(got[0], e)

    def known(self, token_key: str | None) -> tuple[str, str | None, str | None] | None:
        with self._lock:
            return self._known.get(token_key) if token_key else None

    def not_a_token(self, token_key: str | None) -> None:
        """The authorization server does not know this token: it is not asked again."""
        if not token_key:
            return
        with self._lock:
            self._unknown[token_key] = None
            self._unknown.move_to_end(token_key)
            while len(self._unknown) > self._max_known:
                self._unknown.popitem(last=False)

    def unknown(self, token_key: str | None) -> bool:
        with self._lock:
            return bool(token_key) and token_key in self._unknown

    # ------------------------------------------------------------------ writing
    def append(self, entry: dict[str, Any]) -> None:
        """`entry` carries `task_id` (attributed, with `grant_id`, `principal_id`, `attribution`)
        or `reason` (unattributed)."""
        with self._lock:
            self._seq += 1
            e = dict(entry, seq=self._seq, observation_id=aa.new_id("obs"))
            token_key = e.pop("token_key", None)
            task_id = e.get("task_id")
            if isinstance(task_id, str) and task_id:
                self._append_task(task_id, e)
            else:
                e["task_id"] = None
                reason = e.get("reason") if e.get("reason") in REASONS else NO_TOKEN
                version = e.get("protocol_version") or NO_VERSION
                self._totals.add(reason, version)
                self._bucket(_minute(e["at"])).add(reason, version)
                self._sample.append(e)
                if reason == NOT_RESOLVED and token_key:
                    self._wait(token_key, dict(e))

    def _wait(self, token_key: str, e: dict[str, Any]) -> None:
        waiting = self._pending.get(token_key)
        if waiting is None:
            while len(self._pending) >= self._max_pending:
                _, gone = self._pending.popitem(last=False)
                self._pending_entries -= len(gone)
                self._pending_dropped += len(gone)
            waiting = self._pending[token_key] = []
        if len(waiting) >= self._max_pending_each:
            self._pending_dropped += 1
            return
        waiting.append(e)
        self._pending_entries += 1

    def _append_task(self, task_id: str, e: dict[str, Any]) -> None:
        task = self._tasks.get(task_id)
        if task is None:
            while len(self._tasks) >= self.max_tasks:
                gone_id, gone = self._tasks.popitem(last=False)
                self._evicted_tasks += 1
                self._tombstones[aa.sha256_hex(gone_id.encode("utf-8", "surrogateescape"))] = gone.last_at
                while len(self._tombstones) > self._max_tombstones:
                    _, last_at = self._tombstones.popitem(last=False)
                    self._forgotten += 1
                    self._forgotten_until = max(self._forgotten_until, last_at)
            task = self._tasks[task_id] = _Task()
        else:
            self._tasks.move_to_end(task_id)
        task.last_at = max(task.last_at, e["at"])
        e["_fails"] = self._fails(task, e)
        if len(task.head) < self._head_n:
            task.head.append(e)
            return
        if self._tail_n == 0:
            self._overflow(task, e)
            return
        task.tail.append(e)
        if len(task.tail) > self._tail_n:
            self._overflow(task, task.tail.popleft())

    def _overflow(self, task: _Task, e: dict[str, Any]) -> None:
        """A record leaves the latest ones: kept if it would fail a check and there is room for it."""
        if e.get("_fails") and len(task.flagged) < self.per_task_cap:
            task.flagged.append(e)
        else:
            task.dropped += 1

    def _fails(self, task: _Task, e: dict[str, Any]) -> bool:
        """AA-050: would this record fail a protocol check, or is it the first of its kind?"""
        sig = (e.get("principal_id"), e.get("protocol_version"), e.get("protocol_version_body"))
        first = sig not in task.seen
        task.seen.add(sig)
        status = e.get("http_status")
        if type(status) is not int:
            return True
        answered = 200 <= status < 300
        if answered and (e.get("protocol_version") != self.revision
                         or e.get("protocol_version_body") not in (None, self.revision)):
            return True
        if e.get("method") == "tools/call":
            if e.get("mcp_method_header") is not True or e.get("mcp_name_header") is not True:
                return True
            if answered and not isinstance(e.get("decision_id"), str):
                return True
        return first

    def _bucket(self, minute: str) -> _Counts:
        bucket = self._minutes.get(minute)
        if bucket is None:
            bucket = self._minutes[minute] = _Counts()
            while len(self._minutes) > self._max_minutes:
                old, counts = self._minutes.popitem(last=False)
                self._folded.merge(counts)
                self._folded_until = max(self._folded_until, old)
        return bucket

    # ------------------------------------------------------------------ reading
    def _observation(self, e: dict[str, Any]) -> dict[str, Any]:
        data = {k: e.get(k) for k in _DATA_KEYS}
        data.update(pep_id=self.pep_id, grant_id=e.get("grant_id"), principal_id=e.get("principal_id"),
                    task_known=bool(e["task_id"]), task_attribution=e.get("attribution") if e["task_id"] else None)
        return {"observation_id": e["observation_id"], "task_id": e["task_id"] or "", "at": e["at"],
                "kind": "mcp_exchange", "source_class": "enforcement_point", "data": data}

    def task_page(self, task_id: str, after: int, limit: int, since: str | None = None) -> dict[str, Any]:
        """One task's records with position > ``after`` (oldest first, up to ``limit``).
        -> {records, next (position to continue after, or None), complete, task: {state, stored,
        dropped, cap}}. ``complete`` is about THIS task only."""
        with self._lock:
            task = self._tasks.get(task_id)
            tombstoned = aa.sha256_hex(task_id.encode("utf-8", "surrogateescape")) in self._tombstones
            info = {"stored": len(task) if task else 0, "dropped": task.dropped if task else 0,
                    "cap": self.per_task_cap}
            if tombstoned:
                # also when the task was seen again after its eviction: what it did before is gone
                return {"records": [], "next": None, "complete": False, "task": dict(info, state=EVICTED)}
            if task is None:
                if self._forgotten and not (since is not None and since > self._forgotten_until):
                    return {"records": [], "next": None, "complete": False, "task": dict(info, state=POSSIBLY_EVICTED)}
                return {"records": [], "next": None, "complete": True, "task": dict(info, state=NOT_SEEN)}
            entries = task.entries
            chunk = entries[after:after + limit]
            more = after + len(chunk) < len(entries)
            return {"records": [self._observation(e) for e in chunk], "next": after + len(chunk) if more else None,
                    "complete": not more and task.dropped == 0, "task": dict(info, state=TRACKED)}

    def page(self, task_id: str | None, after: int, limit: int) -> tuple[list[dict], int | None, int]:
        """Everything kept (every tracked task's records and the unattributed sample) with seq >
        ``after``, oldest first, up to ``limit``; the seq to continue after, if there are more; and
        how many requests are not among what is kept (unattributed beyond the sample, records over
        a task's cap, evicted tasks counted as one each). With ``task_id``: that task's records only."""
        with self._lock:
            if task_id is not None:
                task = self._tasks.get(task_id)
                rows = list(task.entries) if task else []
            else:
                rows = [e for t in self._tasks.values() for e in t.entries] + list(self._sample)
                rows.sort(key=lambda e: e["seq"])
            rows = [e for e in rows if e["seq"] > after]
            missing = (self._totals.total - len(self._sample)) + sum(t.dropped for t in self._tasks.values()) \
                + self._evicted_tasks
            if len(rows) > limit:
                return [self._observation(e) for e in rows[:limit]], rows[limit - 1]["seq"], missing
            return [self._observation(e) for e in rows], None, missing

    def all(self) -> list[dict[str, Any]]:
        return self.page(None, 0, 10 ** 9)[0]

    def unattributed(self, start: str | None = None, end: str | None = None) -> dict[str, Any]:
        """The unattributed counters. `start` / `end` (RFC 3339) select the minute buckets the
        window touches; `complete` is false when the window reaches back into minutes that were
        folded away."""
        with self._lock:
            lo = _minute(start) if start else ""
            hi = _minute(end) if end else "~"
            records = [dict(counts.to_dict(), minute=minute) for minute, counts in sorted(self._minutes.items())
                       if lo <= minute <= hi]
            complete = not (self._folded.total and lo <= self._folded_until)
            return {"records": records, "complete": complete,
                    "totals": dict(self._totals.to_dict(), folded_into_one_figure=self._folded.total,
                                   folded_until=self._folded_until or None),
                    "sample": [self._observation(e) for e in self._sample]}

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"tasks": len(self._tasks), "attributed_entries": sum(len(t) for t in self._tasks.values()),
                    "attributed_dropped": sum(t.dropped for t in self._tasks.values()),
                    "evicted_tasks": self._evicted_tasks, "tombstones": len(self._tombstones),
                    "tombstones_forgotten": self._forgotten, "unattributed_total": self._totals.total,
                    "sample": len(self._sample), "minutes": len(self._minutes), "known_tokens": len(self._known),
                    "unknown_tokens": len(self._unknown), "pending_tokens": len(self._pending),
                    "pending_entries": self._pending_entries, "pending_dropped": self._pending_dropped}


class ExchangeRecorder:
    """ASGI wrapper around the MCP application. Passes everything through untouched and writes
    one record per HTTP request when the response has started (or the application has failed).

    ``resolve(token)`` asks the authorization server whose token this is: it returns
    ``(task_id, grant_id, principal_id)``, or None for a token the server does not know, and
    raises when the server cannot be asked. It is called off the event loop, after the answer
    has gone out, only for a request that carries a bearer token no tool handler resolved and
    that is not already known."""

    def __init__(self, app: Any, log: ExchangeLog, clock: Callable[[], Any],
                 fingerprint: Callable[[str | None], str | None],
                 resolve: Callable[[str], tuple[str, str | None, str | None] | None] | None = None):
        self._app, self._log, self._clock, self._fingerprint, self._resolve = app, log, clock, fingerprint, resolve

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self._app(scope, receive, send)
        at = aa.format_ts(self._clock())
        holder: dict[str, Any] = {}
        scope[SCOPE_KEY] = holder
        seen = {"body": b"", "over": False, "status": None}

        async def tee():
            message = await receive()
            if message.get("type") == "http.request" and not seen["over"]:
                seen["body"] += message.get("body", b"") or b""
                if len(seen["body"]) > MAX_BODY_BYTES:
                    seen["body"], seen["over"] = b"", True
            return message

        async def note(message):
            if message.get("type") == "http.response.start" and seen["status"] is None:
                seen["status"] = message.get("status")
            await send(message)

        refused = _refused_bearer(scope)
        try:
            if refused:
                # AA-049: not a token. Answered here, before the MCP application, the tool handler or the
                # authorization server sees it; counted, never introspected.
                await _unauthorized(note)
            else:
                await self._app(scope, tee, note)
        finally:
            try:
                with anyio.CancelScope(shield=True):
                    if refused:
                        entry, token = self._refused_entry(scope, at, seen), None
                    else:
                        entry, token = self._entry(scope, at, seen, holder)
                        await self._attribute(entry, token, holder)
                    self._log.append(entry)
            except Exception:  # noqa: BLE001 - recording must never break a request
                pass

    async def _attribute(self, entry: dict[str, Any], token: str | None, holder: dict[str, Any] | None = None) -> None:
        if entry.get("task_id"):
            entry["attribution"] = "grant"
            return
        if token is None:
            return                                   # entry["reason"] is already no_token or malformed_authorization
        key = entry["token_key"]
        got, how = self._log.known(key), "token_fingerprint"
        if got is None and (self._log.unknown(key) or (holder or {}).get("token_unknown") is True):
            self._log.not_a_token(key)               # asked once (by this recorder or the tool handler)
            entry["reason"] = UNKNOWN_TOKEN
            return
        if got is None and self._resolve is not None:
            how = "introspection"
            try:
                got = await anyio.to_thread.run_sync(self._resolve, token)
            except Refused:
                entry["reason"] = REFUSED            # the server answered: not a token it will talk about
                return
            except Exception:  # noqa: BLE001 - the authorization server did not answer
                entry["reason"] = NOT_RESOLVED       # waits for the token to be resolved (ExchangeLog._wait)
                return
            if got is not None:
                self._log.learn(key, *got)
            else:
                self._log.not_a_token(key)
        if got is None:
            entry["reason"] = UNKNOWN_TOKEN
            return
        entry.update(task_id=got[0], grant_id=got[1], principal_id=got[2], attribution=how)

    def _refused_entry(self, scope, at: str, seen: dict[str, Any]) -> dict[str, Any]:
        """The record of a request refused for its bearer value: nothing of the value is kept."""
        headers = _headers(scope)
        try:
            status = int(seen["status"])
        except (TypeError, ValueError):
            status = None
        return {"at": at, "http_method": _name(scope.get("method")), "http_status": status,
                "protocol_version": _name(headers.get("mcp-protocol-version")), "protocol_version_body": None,
                "method": _name(headers.get("mcp-method")), "tool": _name(headers.get("mcp-name")),
                "mcp_method_header": "mcp-method" in headers, "mcp_name_header": "mcp-name" in headers,
                "bearer_presented": True, "token_fp": None, "token_key": None, "decision_id": None, "grant_id": None,
                "task_id": None, "principal_id": None, "reason": BEARER_REFUSED}

    def _entry(self, scope, at: str, seen: dict[str, Any], holder: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        headers = _headers(scope)
        authorization = headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        token = token.strip() if scheme.lower() == "bearer" and token.strip() else None
        method = tool = body_version = None
        if seen["body"]:
            try:
                body = json.loads(seen["body"])
            except (ValueError, RecursionError):
                body = None
            if isinstance(body, dict):
                method = _name(body.get("method"))
                params = body.get("params") if isinstance(body.get("params"), dict) else {}
                if method == "tools/call":
                    tool = _name(params.get("name"))
                meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
                body_version = _name(meta.get(META_VERSION)) or _name(params.get("protocolVersion"))
        try:
            status = int(seen["status"])             # an http.HTTPStatus member is an int, but not `type(..) is int`
        except (TypeError, ValueError):
            status = None
        def held(key):
            return holder.get(key) if isinstance(holder.get(key), str) else None
        return {
            "at": at, "http_method": _name(scope.get("method")), "http_status": status,
            "protocol_version": _name(headers.get("mcp-protocol-version")), "protocol_version_body": body_version,
            "method": method or _name(headers.get("mcp-method")), "tool": tool or _name(headers.get("mcp-name")),
            "mcp_method_header": "mcp-method" in headers, "mcp_name_header": "mcp-name" in headers,
            "bearer_presented": token is not None, "token_fp": self._fingerprint(token),
            "token_key": aa.sha256_hex(token.encode("utf-8", "surrogateescape")) if token is not None else None,
            "decision_id": held("decision_id"), "grant_id": held("grant_id"), "task_id": held("task_id"),
            "principal_id": held("principal_id"),
            "reason": None if token is not None else (MALFORMED if authorization.strip() else NO_TOKEN),
        }, token


def _headers(scope) -> dict[str, str]:
    headers: dict[str, str] = {}
    for k, v in scope.get("headers") or ():
        try:
            headers.setdefault(k.decode("latin-1").lower(), v.decode("latin-1"))
        except Exception:  # noqa: BLE001
            continue
    return headers


def _refused_bearer(scope) -> bool:
    """AA-049: the request names the Bearer scheme with a value that cannot be a token."""
    if scope.get("type") != "http":
        return False
    authorization = _headers(scope).get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    token = token.strip()
    return scheme.lower() == "bearer" and bool(token) and not bearer_well_formed(token)


_REFUSAL = json.dumps({"error": "invalid_token", "error_description": "the bearer value is not a token"}).encode()


async def _unauthorized(send) -> None:
    await send({"type": "http.response.start", "status": 401, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(_REFUSAL)).encode()),
        (b"www-authenticate", b'Bearer error="invalid_token"')]})
    await send({"type": "http.response.body", "body": _REFUSAL})


def resolver(introspect: Callable[[str], dict[str, Any]]) -> Callable[[str], tuple[str, str | None, str | None] | None]:
    """`resolve` for the recorder from the enforcement point's own introspection call. A token the
    server knows resolves whether or not it is still active (an inactive answer names the grant,
    an addition to the interface the enforcer already relies on)."""
    def resolve(token: str):
        info = introspect(token)
        task_id = info.get("task_id")
        if not isinstance(task_id, str) or not task_id:
            return None
        grant = info.get("grant") if isinstance(info.get("grant"), dict) else {}
        grant_id = info.get("grant_id") if isinstance(info.get("grant_id"), str) else grant.get("grant_id")
        principal = info.get("principal") if isinstance(info.get("principal"), dict) else {}
        return (task_id, grant_id if isinstance(grant_id, str) else None,
                principal.get("principal_id") if isinstance(principal.get("principal_id"), str) else None)
    return resolve


def normal_ts(ts: str) -> str:
    """`ts` (RFC 3339 UTC) in the contract's fixed-width form, so that it compares as text; raises ContractError."""
    return aa.format_ts(aa.parse_ts(ts).astimezone(_dt.timezone.utc))
