"""Evidence sources over HTTP: the simulated ERP's read-only audit API, the authorization
server's audit view and the enforcement point's decision log. Nothing is imported from them.

    GET {base_url}/audit/purchase-orders?stamped_grant_id=..&vendor_id=..&status=..&po_id=..
                                         &updated_after=..&limit=..&cursor=..
    Authorization: Bearer <audit token>
    200 {"records": [...], "complete": bool, "next_cursor": str|null, "as_of": ts, "snapshot_version": int}

`fetch` follows cursors until the server says complete. Anything else is an incomplete read with
an error string: an HTTP status other than 200, a redirect, a timeout, a Content-Type that is
not application/json, a body that is not JSON or is nested deeper / holds more values than the
limits allow, a missing or wrongly typed key, a page longer than the limit, `complete` without
the end of the cursor chain (or the reverse), a repeated cursor, a response over the size limit,
or reaching the page limit. `complete=false` with no cursor is the server saying its answer is
cut short: incomplete, flagged `truncated`. Reaching the page limit or the size or count limit
is flagged `over_budget`: nothing failed, the answer is larger than one read may be. `fetch`
never raises and never returns an empty success for a failed read.

Query (AA-035): `{"collection"}` plus any of `stamped_grant_id`, `where: {field: string}` for the
fields the ERP filters on (`vendor_id`, `status`, `po_id`), `updated_after: <RFC 3339>` and
`consistency: "monotone"`. `pushdown(collection)` declares these.

A snapshot that moves between pages. The ERP's `snapshot_version` is global: it moves with any
write by anybody. Each page is its own consistent read, and the cursor is a keyset over the
append-only order number. When the version differs between two pages of one read:

  * default (a read whose records are evidence for a criterion or for the write join): the read
    is started again, up to `snapshot_retries` times. From the second attempt on the pages are
    read through whatever the version does, and then the ERP is asked one more question: is
    there any record that passes this read's immutable filters (`stamped_grant_id`, `vendor_id`,
    `po_id`) and was changed after the last answer of the previous attempt (`updated_after`,
    one microsecond earlier, `limit=1`)? If there is none, no record this read is about changed
    while it was being read, so the pages are one consistent view, and writes of other tasks do
    not invalidate a read filtered to this task's grant. If there is one, or the question
    cannot be asked, the next attempt follows; after the last one the read is incomplete
    ("snapshot changed during pagination").
  * `consistency: "monotone"` (existence checks only): the pages are kept as they are and the
    result is flagged `snapshot_moved`. Every record that existed when the first page was read
    is in the result once, each as it was at some moment at or after that; `as_of` is the
    earliest page's.

`HttpGrantSource` reads the authorization server's audit view:

    GET {base_url}/audit/grants?task_id=..      GET {base_url}/audit/events?task_id=..
    Authorization: Basic <verifier client id : secret>
    200 {"records": [...], "complete": bool, "as_of": ts}

`HttpDecisionSource` reads the enforcement point's decision log (AA-034):

    GET {base_url}/audit/decisions?task_id=..|grant_id=..&limit=..&cursor=..
    Authorization: Bearer <decision audit token>
    200 {"records": [PolicyDecision...], "complete": bool, "next_cursor": str|null, "as_of": ts}

`HttpObservationSource` reads the enforcement point's MCP exchange observations (AA-020):

    GET {base_url}/audit/mcp-exchanges?task_id=..&limit=..&cursor=..
    Authorization: Bearer <decision audit token>
    200 {"records": [ExecutionObservation kind mcp_exchange...], "complete": bool, "next_cursor": str|null,
         "as_of": ts, "dropped": int}
"""
from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import socket
import urllib.error
import urllib.request
from typing import Any, Mapping
from urllib.parse import urlencode, urlsplit

import aa_contracts as aa

from . import jsonlimits
from .sources import (CAP_MONOTONE, CAP_UPDATED_AFTER, DECISIONS_COLLECTION, DEFAULT_SCHEMAS,
                      GRANT_EVENTS_COLLECTION, GRANTS_COLLECTION, MCP_EXCHANGES_COLLECTION,
                      MCP_UNATTRIBUTED_COLLECTION, STAMP_FIELD,
                      CollectionSchema, SourceResult)

_LOOPBACK = ("127.0.0.1", "localhost", "::1")
DEFAULT_COLLECTIONS = {"purchase_orders": "/audit/purchase-orders"}
DEFAULT_GRANT_PATHS = {GRANTS_COLLECTION: "/audit/grants", GRANT_EVENTS_COLLECTION: "/audit/events"}
#: collection -> fields the ERP audit API filters on with equality, besides the grant stamp
DEFAULT_FILTERS = {"purchase_orders": ("vendor_id", "status", "po_id")}
#: filters on fields of a record that never change once it exists
DEFAULT_IMMUTABLE_FILTERS = (STAMP_FIELD, "vendor_id", "po_id")
_RESERVED = frozenset({"limit", "cursor", CAP_UPDATED_AFTER, STAMP_FIELD, "collection", "where", "consistency"})
_QUERY_KEYS = frozenset({"collection", STAMP_FIELD, "where", CAP_UPDATED_AFTER, "consistency"})
#: error texts of `get_json` that mean "larger than one read may be", nothing else
_OVER_SIZE = "response larger than the size limit"
_OVER_COUNT = "body exceeds the verifier's limits (more than"


def is_over_budget(error: str | None) -> bool:
    return isinstance(error, str) and (error.startswith(_OVER_SIZE) or error.startswith(_OVER_COUNT))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):      # a redirect would carry the token elsewhere
        return None


def _base_url(base_url: Any, allow_non_loopback: bool) -> str:
    try:
        url = urlsplit(base_url)
        host, _ = url.hostname, url.port
    except (ValueError, AttributeError, TypeError):
        raise ValueError("base_url is not a URL") from None
    if url.scheme not in ("http", "https") or not host or url.query or url.fragment or url.username \
            or url.password or url.path not in ("", "/"):
        raise ValueError("base_url must be http(s)://host[:port] with no path, query or credentials")
    if host not in _LOOPBACK and not allow_non_loopback:
        raise ValueError("base_url must be a loopback address")
    return f"{url.scheme}://{url.netloc}"


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def get_json(opener: urllib.request.OpenerDirector, url: str, headers: Mapping[str, str], *, timeout_s: float,
             max_bytes: int, max_depth: int, max_nodes: int) -> tuple[Any, str | None]:
    """-> (parsed JSON body, None) or (None, error text). The credential is never in the text,
    and neither is anything the server sent."""
    _, body, error = request_json(opener, "GET", url, headers, None, timeout_s=timeout_s, max_bytes=max_bytes,
                                  max_depth=max_depth, max_nodes=max_nodes)
    return body, error


def request_json(opener: urllib.request.OpenerDirector, method: str, url: str, headers: Mapping[str, str],
                 body: bytes | None, *, timeout_s: float, max_bytes: int, max_depth: int, max_nodes: int
                 ) -> tuple[int | None, Any, str | None]:
    """One request with the same hardening for every HTTP source and for the A2A observer
    (AA-019): no proxy, no redirect, a timeout, a size limit, a depth and count limit.
    -> (HTTP status or None, parsed JSON body or None, error text or None). Only a 200 with a JSON
    body is not an error. The credential is never in the text, and neither is anything the server
    sent."""
    req = urllib.request.Request(url, headers=dict(headers), method=method, data=body)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = resp.status
            if status != 200:
                return status, None, f"HTTP {status}"
            ctype = resp.headers.get_content_type() if resp.headers.get("Content-Type") else None
            raw = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, None, f"HTTP {exc.code}"
    except (TimeoutError, socket.timeout):
        return None, None, f"timeout after {timeout_s:g}s"
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return None, None, f"timeout after {timeout_s:g}s"
        return None, None, f"connection failed ({type(reason).__name__})"
    except (OSError, ValueError) as exc:
        return None, None, f"transport error ({type(exc).__name__})"
    if ctype != "application/json":
        return status, None, "Content-Type is not application/json"
    if len(raw) > max_bytes:
        return status, None, "response larger than the size limit"
    try:
        return status, jsonlimits.parse(raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes), None
    except jsonlimits.LimitError as exc:
        return status, None, f"body exceeds the verifier's limits ({exc})"
    except aa.ContractError:
        return status, None, "body is not valid JSON"
    except (ValueError, RecursionError, MemoryError) as exc:
        return status, None, f"body could not be parsed ({type(exc).__name__})"


class HttpAuditSource:
    source_class = aa.EvidenceSourceClass.SYSTEM_OF_RECORD

    def __init__(self, source_id: str, base_url: str, token: str, *,
                 collections: dict[str, str] | None = None, page_limit: int = 100, max_pages: int = 50,
                 timeout_s: float = 5.0, max_response_bytes: int = 8_000_000,
                 max_json_depth: int = jsonlimits.DEFAULT_MAX_DEPTH,
                 max_json_nodes: int = jsonlimits.DEFAULT_MAX_NODES,
                 schemas: Mapping[str, CollectionSchema] | None = None,
                 filters: Mapping[str, Any] | None = None,
                 immutable_filters: Any = DEFAULT_IMMUTABLE_FILTERS, updated_after: bool = True,
                 snapshot_retries: int = 2, allow_non_loopback: bool = False) -> None:
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source_id must be a non-empty string")
        if not isinstance(token, str) or not token.strip() or any(c in token for c in "\r\n"):
            raise ValueError("an audit token is required")
        self._base = _base_url(base_url, allow_non_loopback)
        if type(page_limit) is not int or page_limit < 1 or type(max_pages) is not int or max_pages < 1:
            raise ValueError("page_limit and max_pages must be positive integers")
        if type(snapshot_retries) is not int or not 0 <= snapshot_retries <= 10:
            raise ValueError("snapshot_retries must be an integer from 0 to 10")
        self._filters = {name: frozenset(fields)
                         for name, fields in dict(DEFAULT_FILTERS if filters is None else filters).items()}
        for name, fields in self._filters.items():
            if not isinstance(name, str) or not all(isinstance(f, str) and f and f not in _RESERVED for f in fields):
                raise ValueError("filters must map a collection name to field names")
        self._immutable = frozenset(immutable_filters)
        self._updated_after, self._retries = bool(updated_after), snapshot_retries
        for n in (max_json_depth, max_json_nodes, max_response_bytes):
            if type(n) is not int or n < 1:
                raise ValueError("size, depth and count limits must be positive integers")
        self._max_depth, self._max_nodes = max_json_depth, max_json_nodes
        self._schemas = dict(DEFAULT_SCHEMAS if schemas is None else schemas)
        for name, schema in self._schemas.items():
            if not isinstance(name, str) or not isinstance(schema, CollectionSchema):
                raise ValueError("schemas must map a collection name to a CollectionSchema")
        self.source_id = source_id
        self._auth = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}
        self._collections = dict(DEFAULT_COLLECTIONS if collections is None else collections)
        for name, path in self._collections.items():
            if not isinstance(name, str) or not isinstance(path, str) or not path.startswith("/") or "?" in path:
                raise ValueError("collections must map a collection name to an absolute path")
        self._page_limit, self._max_pages = page_limit, max_pages
        self._timeout_s, self._max_bytes = timeout_s, max_response_bytes
        self._opener = _opener()

    def __repr__(self) -> str:
        return f"HttpAuditSource({self.source_id!r}, {self._base!r})"

    def describe(self, collection: str) -> CollectionSchema | None:
        """The declared fields, kinds and primary key of a collection this source serves."""
        return self._schemas.get(collection) if collection in self._collections else None

    def pushdown(self, collection: str) -> frozenset[str]:
        """Fields this source filters on with string equality, plus `updated_after` and `monotone`."""
        if collection not in self._collections:
            return frozenset()
        caps = set(self._filters.get(collection, ())) | {CAP_MONOTONE}
        if self._updated_after:
            caps.add(CAP_UPDATED_AFTER)
        return frozenset(caps)

    # ------------------------------------------------------------------ fetch
    def fetch(self, query: dict) -> SourceResult:
        method = "GET (query refused)"
        try:
            if not isinstance(query, dict) or set(query) - _QUERY_KEYS:
                return self._fail([], "unsupported query: only collection, stamped_grant_id, where, updated_after "
                                      "and consistency are accepted", method)
            name = query.get("collection")
            path = self._collections.get(name) if isinstance(name, str) else None
            if path is None:
                return self._fail([], "unsupported query: unknown collection", method)
            method = f"GET {path}"
            params: dict[str, str] = {}
            if STAMP_FIELD in query:
                if not isinstance(query[STAMP_FIELD], str) or not query[STAMP_FIELD]:
                    return self._fail([], "unsupported query: stamped_grant_id must be a non-empty string", method)
                params[STAMP_FIELD] = query[STAMP_FIELD]
            if "where" in query:
                where = query["where"]
                allowed = self._filters.get(name, frozenset())
                if not isinstance(where, dict) or not all(
                        k in allowed and isinstance(v, str) and v for k, v in where.items()):
                    return self._fail([], "unsupported query: where must map a filterable field to a non-empty "
                                          "string", method)
                params.update(where)
            if CAP_UPDATED_AFTER in query:
                try:
                    aa.parse_ts(query[CAP_UPDATED_AFTER])
                except aa.ContractError:
                    return self._fail([], "unsupported query: updated_after must be an RFC 3339 UTC timestamp", method)
                if not self._updated_after:
                    return self._fail([], "unsupported query: this source has no updated_after filter", method)
                params[CAP_UPDATED_AFTER] = query[CAP_UPDATED_AFTER]
            if query.get("consistency", CAP_MONOTONE) != CAP_MONOTONE:
                return self._fail([], "unsupported query: consistency must be monotone or absent", method)
            params["limit"] = str(self._page_limit)
            return self._read(path, params, method, tolerate="consistency" in query)
        except Exception as exc:          # last line of defence: fetch must not raise
            return self._fail([], f"unexpected {type(exc).__name__}", method)

    def _fail(self, records: list[dict], error: str, method: str, as_of: Any = None,
              version: Any = None, truncated: bool = False, over_budget: bool = False) -> SourceResult:
        return SourceResult(records=records, complete=False, error=error, as_of=as_of, method=method,
                            snapshot_version=version, truncated=truncated, over_budget=over_budget)

    def _read(self, path: str, params: dict[str, str], method: str, tolerate: bool) -> SourceResult:
        """One read, started again while the snapshot moves under it (see the module docstring)."""
        anchor: str | None = None
        attempts = self._retries + 1
        for _ in range(attempts):
            result, moved, latest = self._paginate(path, params, method, stop_on_move=anchor is None and not tolerate)
            if result is not None and not result.complete:
                return result
            if result is not None and not moved:
                return result
            if result is not None and tolerate:
                return dataclasses.replace(result, snapshot_moved=True)
            if result is not None:                        # whole, but the version moved: did it matter?
                quiet, problem = self._quiet_since(path, params, anchor)
                if quiet:
                    return result
                if problem is not None:
                    return self._fail([], f"snapshot changed during pagination and the stability check failed "
                                          f"({problem})", method)
            if latest is None:
                break
            anchor = aa.format_ts(aa.parse_ts(latest) - dt.timedelta(microseconds=1))
        return self._fail([], f"snapshot changed during pagination in each of {attempts} attempt(s)", method)

    def _quiet_since(self, path: str, params: dict[str, str], anchor: str | None) -> tuple[bool, str | None]:
        """Has no record that passes this read's immutable filters changed after `anchor`?
        -> (True, None) yes, quiet; (False, None) something changed; (False, why) cannot be asked."""
        if anchor is None or not self._updated_after:
            return False, None
        q = {k: v for k, v in params.items() if k in self._immutable}
        since = anchor
        if CAP_UPDATED_AFTER in params and aa.parse_ts(params[CAP_UPDATED_AFTER]) > aa.parse_ts(anchor):
            since = params[CAP_UPDATED_AFTER]
        q.update({CAP_UPDATED_AFTER: since, "limit": "1"})
        body, error = self._get(f"{self._base}{path}?{urlencode(q)}")
        if error is not None:
            return False, error
        problem = self._shape_problem(body)
        if problem is not None:
            return False, f"wrong shape: {problem}"
        return (not body["records"] and body["complete"] is True), None

    def _paginate(self, path: str, params: dict[str, str], method: str, stop_on_move: bool
                  ) -> tuple[SourceResult | None, bool, str | None]:
        """-> (result, the snapshot version moved between pages, latest page time seen).
        `result` is None only when the version moved and `stop_on_move` is set."""
        records: list[dict] = []
        seen_cursors: set[str] = set()
        as_of: str | None = None
        latest: str | None = None
        version: int | None = None
        moved = False
        cursor: str | None = None
        for page_no in range(1, self._max_pages + 1):
            q = dict(params)
            if cursor is not None:
                q["cursor"] = cursor
            body, error = self._get(f"{self._base}{path}?{urlencode(q)}")
            if error is not None:
                over = is_over_budget(error)
                return self._fail([] if over else records, f"page {page_no}: {error}", method, as_of, version,
                                  over_budget=over), moved, latest
            problem = self._shape_problem(body)
            if problem is not None:
                return self._fail(records, f"page {page_no}: wrong shape: {problem}", method, as_of, version), \
                    moved, latest
            if latest is None or aa.parse_ts(body["as_of"]) > aa.parse_ts(latest):
                latest = body["as_of"]
            if version is not None and body["snapshot_version"] != version:
                moved = True
                if stop_on_move:
                    return None, True, latest
            else:
                version = body["snapshot_version"]
            if as_of is None or aa.parse_ts(body["as_of"]) < aa.parse_ts(as_of):
                as_of = body["as_of"]                      # the earliest page time is the honest one
            records.extend(body["records"])
            nxt = body["next_cursor"]
            if body["complete"]:
                if nxt is not None:
                    return self._fail(records, f"page {page_no}: complete=true with a next_cursor", method, as_of,
                                      version), moved, latest
                return SourceResult(records=records, complete=True, error=None, as_of=as_of, method=method,
                                    snapshot_version=version), moved, latest
            if nxt is None:
                return self._fail(records, f"page {page_no}: the source reported a truncated answer "
                                           f"(complete=false, no next_cursor)", method, as_of, version,
                                  truncated=True), moved, latest
            if nxt in seen_cursors or nxt == cursor:
                return self._fail(records, f"page {page_no}: cursor repeated", method, as_of, version), moved, latest
            seen_cursors.add(nxt)
            cursor = nxt
        return self._fail([], f"over budget: pagination not finished after the page limit of {self._max_pages} "
                              f"page(s)", method, as_of, version, over_budget=True), moved, latest

    def _shape_problem(self, body: Any) -> str | None:
        if not isinstance(body, dict):
            return "body is not an object"
        for key in ("records", "complete", "next_cursor", "as_of", "snapshot_version"):
            if key not in body:
                return f"missing key {key}"
        if not isinstance(body["records"], list) or not all(isinstance(r, dict) for r in body["records"]):
            return "records is not an array of objects"
        if len(body["records"]) > self._page_limit:
            return "page longer than the requested limit"
        if type(body["complete"]) is not bool:
            return "complete is not a boolean"
        if body["next_cursor"] is not None and (not isinstance(body["next_cursor"], str) or not body["next_cursor"]):
            return "next_cursor is neither null nor a non-empty string"
        if type(body["snapshot_version"]) is not int:
            return "snapshot_version is not an integer"
        try:
            aa.parse_ts(body["as_of"])
        except aa.ContractError:
            return "as_of is not an RFC 3339 UTC timestamp"
        return None

    def _get(self, url: str) -> tuple[Any, str | None]:
        return get_json(self._opener, url, self._auth, timeout_s=self._timeout_s, max_bytes=self._max_bytes,
                        max_depth=self._max_depth, max_nodes=self._max_nodes)


class HttpGrantSource:
    """GrantSource for the simulated authorization server's audit endpoints (verifier credential,
    HTTP Basic). One request per read; the endpoints do not paginate, so an answer that carries a
    cursor or says `complete=false` is an incomplete read. Never raises."""
    source_class = aa.EvidenceSourceClass.AUTHORIZATION_SERVER

    def __init__(self, source_id: str, base_url: str, client_id: str, client_secret: str, *,
                 paths: Mapping[str, str] | None = None, timeout_s: float = 5.0,
                 max_response_bytes: int = 8_000_000, max_records: int = 100_000,
                 max_json_depth: int = jsonlimits.DEFAULT_MAX_DEPTH,
                 max_json_nodes: int = jsonlimits.DEFAULT_MAX_NODES, allow_non_loopback: bool = False) -> None:
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source_id must be a non-empty string")
        if not isinstance(client_id, str) or not client_id or any(c in client_id for c in ":\r\n"):
            raise ValueError("client_id must be a non-empty string without a colon")
        if not isinstance(client_secret, str) or not client_secret.strip() or any(c in client_secret for c in "\r\n"):
            raise ValueError("the verifier's client secret is required")
        self._base = _base_url(base_url, allow_non_loopback)
        for n in (max_json_depth, max_json_nodes, max_response_bytes, max_records):
            if type(n) is not int or n < 1:
                raise ValueError("size, depth and count limits must be positive integers")
        self._paths = dict(DEFAULT_GRANT_PATHS if paths is None else paths)
        for name, path in self._paths.items():
            if name not in DEFAULT_GRANT_PATHS or not isinstance(path, str) or not path.startswith("/") or "?" in path:
                raise ValueError("paths must map grants / grant_events to an absolute path")
        self.source_id = source_id
        pair = f"{client_id}:{client_secret.strip()}".encode("utf-8")
        self._auth = {"Authorization": "Basic " + base64.b64encode(pair).decode("ascii"), "Accept": "application/json"}
        self._timeout_s, self._max_bytes, self._max_records = timeout_s, max_response_bytes, max_records
        self._max_depth, self._max_nodes = max_json_depth, max_json_nodes
        self._opener = _opener()

    def __repr__(self) -> str:
        return f"HttpGrantSource({self.source_id!r}, {self._base!r})"

    def fetch(self, query: dict) -> SourceResult:
        method = "GET (query refused)"

        def fail(error: str, as_of: Any = None, truncated: bool = False, over_budget: bool = False) -> SourceResult:
            return SourceResult(records=[], complete=False, error=error, as_of=as_of, method=method,
                                truncated=truncated, over_budget=over_budget)
        try:
            if not isinstance(query, dict) or set(query) != {"collection", "task_id"}:
                return fail("unsupported query: exactly collection and task_id are accepted")
            path = self._paths.get(query["collection"]) if isinstance(query["collection"], str) else None
            if path is None:
                return fail("unsupported query: unknown collection")
            if not isinstance(query["task_id"], str) or not query["task_id"]:
                return fail("unsupported query: task_id must be a non-empty string")
            method = f"GET {path}"
            body, error = get_json(self._opener, f"{self._base}{path}?{urlencode({'task_id': query['task_id']})}",
                                   self._auth, timeout_s=self._timeout_s, max_bytes=self._max_bytes,
                                   max_depth=self._max_depth, max_nodes=self._max_nodes)
            if error is not None:
                return fail(error, over_budget=is_over_budget(error))
            if not isinstance(body, dict):
                return fail("wrong shape: body is not an object")
            for key in ("records", "complete", "as_of"):
                if key not in body:
                    return fail(f"wrong shape: missing key {key}")
            if not isinstance(body["records"], list) or not all(isinstance(r, dict) for r in body["records"]):
                return fail("wrong shape: records is not an array of objects")
            if len(body["records"]) > self._max_records:
                return fail(f"more records than the count limit ({len(body['records'])} records; the limit "
                            f"is {self._max_records})", over_budget=True)
            if type(body["complete"]) is not bool:
                return fail("wrong shape: complete is not a boolean")
            try:
                aa.parse_ts(body["as_of"])
            except aa.ContractError:
                return fail("wrong shape: as_of is not an RFC 3339 UTC timestamp")
            if body.get("next_cursor") is not None:
                return fail("the answer carries a cursor; this endpoint is read in one request", body["as_of"], True)
            if not body["complete"]:
                return fail("the authorization server reported an incomplete answer", body["as_of"], True)
            return SourceResult(records=body["records"], complete=True, error=None, as_of=body["as_of"],
                                method=method)
        except Exception as exc:          # last line of defence: fetch must not raise
            return fail(f"unexpected {type(exc).__name__}")


class HttpDecisionSource:
    """DecisionSource for the enforcement point's audit endpoint (AA-034), read with the verifier's
    own bearer credential. Follows cursors until the server says complete. Every record must be
    a PolicyDecision and must match the filter that was asked for. Never raises."""
    source_class = aa.EvidenceSourceClass.ENFORCEMENT_POINT

    def __init__(self, source_id: str, base_url: str, token: str, *, pep_id: str, path: str = "/audit/decisions",
                 page_limit: int = 500, max_pages: int = 200, timeout_s: float = 5.0,
                 max_response_bytes: int = 8_000_000, max_json_depth: int = jsonlimits.DEFAULT_MAX_DEPTH,
                 max_json_nodes: int = jsonlimits.DEFAULT_MAX_NODES, allow_non_loopback: bool = False) -> None:
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source_id must be a non-empty string")
        if not isinstance(pep_id, str) or not pep_id:
            raise ValueError("pep_id must be a non-empty string: the enforcement point whose log this is")
        if not isinstance(token, str) or not token.strip() or any(c in token for c in "\r\n"):
            raise ValueError("the decision audit token is required")
        self._base = _base_url(base_url, allow_non_loopback)
        if not isinstance(path, str) or not path.startswith("/") or "?" in path:
            raise ValueError("path must be an absolute path")
        for n in (page_limit, max_pages, max_json_depth, max_json_nodes, max_response_bytes):
            if type(n) is not int or n < 1:
                raise ValueError("page, size, depth and count limits must be positive integers")
        self.source_id, self.pep_id = source_id, pep_id
        self._path, self._page_limit, self._max_pages = path, page_limit, max_pages
        self._auth = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}
        self._timeout_s, self._max_bytes = timeout_s, max_response_bytes
        self._max_depth, self._max_nodes = max_json_depth, max_json_nodes
        self._opener = _opener()

    def __repr__(self) -> str:
        return f"HttpDecisionSource({self.source_id!r}, {self._base!r}, pep_id={self.pep_id!r})"

    def fetch(self, query: dict) -> SourceResult:
        method = "GET (query refused)"

        def fail(error: str, records: list[dict] | None = None, as_of: Any = None, truncated: bool = False,
                 over_budget: bool = False) -> SourceResult:
            return SourceResult(records=records or [], complete=False, error=error, as_of=as_of, method=method,
                                truncated=truncated, over_budget=over_budget)
        try:
            if not isinstance(query, dict) or query.get("collection") != DECISIONS_COLLECTION \
                    or set(query) not in ({"collection", "task_id"}, {"collection", "grant_id"}):
                return fail("unsupported query: collection decisions with exactly one of task_id and grant_id")
            key = "task_id" if "task_id" in query else "grant_id"
            wanted = query[key]
            if not isinstance(wanted, str) or not wanted:
                return fail(f"unsupported query: {key} must be a non-empty string")
            method = f"GET {self._path}"
            records: list[dict] = []
            seen: set[str] = set()
            as_of: str | None = None
            cursor: str | None = None
            for page_no in range(1, self._max_pages + 1):
                q = {key: wanted, "limit": str(self._page_limit)}
                if cursor is not None:
                    q["cursor"] = cursor
                body, error = get_json(self._opener, f"{self._base}{self._path}?{urlencode(q)}", self._auth,
                                       timeout_s=self._timeout_s, max_bytes=self._max_bytes,
                                       max_depth=self._max_depth, max_nodes=self._max_nodes)
                if error is not None:
                    return fail(f"page {page_no}: {error}", records, as_of, over_budget=is_over_budget(error))
                problem = self._shape_problem(body, key, wanted)
                if problem is not None:
                    return fail(f"page {page_no}: wrong shape: {problem}", records, as_of)
                if as_of is None or aa.parse_ts(body["as_of"]) < aa.parse_ts(as_of):
                    as_of = body["as_of"]
                records.extend(body["records"])
                nxt = body["next_cursor"]
                if body["complete"]:
                    if nxt is not None:
                        return fail(f"page {page_no}: complete=true with a next_cursor", records, as_of)
                    return SourceResult(records=records, complete=True, error=None, as_of=as_of, method=method)
                if nxt is None:
                    return fail(f"page {page_no}: the enforcement point reported a truncated answer "
                                f"(complete=false, no next_cursor)", records, as_of, truncated=True)
                if nxt in seen or nxt == cursor:
                    return fail(f"page {page_no}: cursor repeated", records, as_of)
                seen.add(nxt)
                cursor = nxt
            return fail(f"over budget: pagination not finished after the page limit of {self._max_pages} page(s)",
                        None, as_of, over_budget=True)
        except Exception as exc:          # last line of defence: fetch must not raise
            return fail(f"unexpected {type(exc).__name__}")

    def _shape_problem(self, body: Any, key: str, wanted: str) -> str | None:
        if not isinstance(body, dict):
            return "body is not an object"
        for name in ("records", "complete", "next_cursor", "as_of"):
            if name not in body:
                return f"missing key {name}"
        if not isinstance(body["records"], list) or not all(isinstance(r, dict) for r in body["records"]):
            return "records is not an array of objects"
        if len(body["records"]) > self._page_limit:
            return "page longer than the requested limit"
        if type(body["complete"]) is not bool:
            return "complete is not a boolean"
        if body["next_cursor"] is not None and (not isinstance(body["next_cursor"], str) or not body["next_cursor"]):
            return "next_cursor is neither null nor a non-empty string"
        try:
            aa.parse_ts(body["as_of"])
        except aa.ContractError:
            return "as_of is not an RFC 3339 UTC timestamp"
        for i, rec in enumerate(body["records"]):
            try:
                aa.PolicyDecision.from_dict(rec)
            except aa.ContractError:
                return f"record {i + 1} of the page is not a PolicyDecision"      # nothing the server sent is echoed
            if rec.get(key) != wanted:
                return f"record {i + 1} of the page does not match the requested {key}"
        return None


class HttpObservationSource:
    """Source for the enforcement point's MCP exchange observations (AA-020), read with the
    verifier's own bearer credential. Same hardening and the same envelope rules as
    `HttpDecisionSource`. Every record must be an ExecutionObservation of kind `mcp_exchange` and
    source class `enforcement_point` and, when a task was asked for, of that task. A last page
    that says `complete=false` (the enforcement point dropped entries from its bounded log) is a
    truncated read. Never raises.

    Queries:
      `{"collection": "mcp_exchanges", "task_id": t}` and optionally `"since": <RFC 3339>` (the
          moment before which the task cannot have made a request): the task's own records. Since
          AA-045 `complete` is about that task only; an answer that is not complete says why in
          `task.state` / `task.dropped`, and the error of the read repeats it;
      `{"collection": "mcp_exchanges"}`: everything the enforcement point keeps;
      `{"collection": "mcp_unattributed", "from": ts, "to": ts}`: one record per minute the
          window touches, `{"minute", "total", "by_reason", "by_version"}`: the requests the
          enforcement point could not attribute to any task (`GET {unattributed_path}`)."""
    source_class = aa.EvidenceSourceClass.ENFORCEMENT_POINT

    def __init__(self, source_id: str, base_url: str, token: str, *, pep_id: str, path: str = "/audit/mcp-exchanges",
                 unattributed_path: str = "/audit/mcp-unattributed",
                 page_limit: int = 500, max_pages: int = 200, timeout_s: float = 5.0,
                 max_response_bytes: int = 8_000_000, max_json_depth: int = jsonlimits.DEFAULT_MAX_DEPTH,
                 max_json_nodes: int = jsonlimits.DEFAULT_MAX_NODES, allow_non_loopback: bool = False) -> None:
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source_id must be a non-empty string")
        if not isinstance(pep_id, str) or not pep_id:
            raise ValueError("pep_id must be a non-empty string: the enforcement point whose exchanges these are")
        if not isinstance(token, str) or not token.strip() or any(c in token for c in "\r\n"):
            raise ValueError("the audit token is required")
        self._base = _base_url(base_url, allow_non_loopback)
        for one in (path, unattributed_path):
            if not isinstance(one, str) or not one.startswith("/") or "?" in one:
                raise ValueError("path must be an absolute path")
        self._unattributed_path = unattributed_path
        for n in (page_limit, max_pages, max_json_depth, max_json_nodes, max_response_bytes):
            if type(n) is not int or n < 1:
                raise ValueError("page, size, depth and count limits must be positive integers")
        self.source_id, self.pep_id = source_id, pep_id
        self._path, self._page_limit, self._max_pages = path, page_limit, max_pages
        self._auth = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}
        self._timeout_s, self._max_bytes = timeout_s, max_response_bytes
        self._max_depth, self._max_nodes = max_json_depth, max_json_nodes
        self._opener = _opener()

    def __repr__(self) -> str:
        return f"HttpObservationSource({self.source_id!r}, {self._base!r}, pep_id={self.pep_id!r})"

    def fetch(self, query: dict) -> SourceResult:
        method = "GET (query refused)"

        def fail(error: str, records: list[dict] | None = None, as_of: Any = None, truncated: bool = False,
                 over_budget: bool = False) -> SourceResult:
            return SourceResult(records=records or [], complete=False, error=error, as_of=as_of, method=method,
                                truncated=truncated, over_budget=over_budget)
        try:
            if isinstance(query, dict) and query.get("collection") == MCP_UNATTRIBUTED_COLLECTION:
                method = f"GET {self._unattributed_path}"
                return self._unattributed(query, fail, method)
            if not isinstance(query, dict) or query.get("collection") != MCP_EXCHANGES_COLLECTION \
                    or set(query) not in ({"collection"}, {"collection", "task_id"}, {"collection", "task_id", "since"}):
                return fail("unsupported query: collection mcp_exchanges, optionally with task_id (and since)")
            wanted = query.get("task_id")
            if "task_id" in query and (not isinstance(wanted, str) or not wanted):
                return fail("unsupported query: task_id must be a non-empty string")
            since = query.get("since")
            if "since" in query:
                try:
                    aa.parse_ts(since)
                except (aa.ContractError, TypeError):
                    return fail("unsupported query: since must be an RFC 3339 UTC timestamp")
            method = f"GET {self._path}"
            records: list[dict] = []
            seen: set[str] = set()
            as_of: str | None = None
            cursor: str | None = None
            for page_no in range(1, self._max_pages + 1):
                q = {"limit": str(self._page_limit)}
                if wanted is not None:
                    q["task_id"] = wanted
                if since is not None:
                    q["since"] = since
                if cursor is not None:
                    q["cursor"] = cursor
                body, error = get_json(self._opener, f"{self._base}{self._path}?{urlencode(q)}", self._auth,
                                       timeout_s=self._timeout_s, max_bytes=self._max_bytes,
                                       max_depth=self._max_depth, max_nodes=self._max_nodes)
                if error is not None:
                    return fail(f"page {page_no}: {error}", records, as_of, over_budget=is_over_budget(error))
                problem = self._shape_problem(body, wanted)
                if problem is not None:
                    return fail(f"page {page_no}: wrong shape: {problem}", records, as_of)
                if as_of is None or aa.parse_ts(body["as_of"]) < aa.parse_ts(as_of):
                    as_of = body["as_of"]
                records.extend(body["records"])
                nxt = body["next_cursor"]
                if body["complete"]:
                    if nxt is not None:
                        return fail(f"page {page_no}: complete=true with a next_cursor", records, as_of)
                    return SourceResult(records=records, complete=True, error=None, as_of=as_of, method=method)
                if nxt is None:
                    return fail(f"page {page_no}: the enforcement point reported a truncated answer (complete=false, "
                                f"no next_cursor): {_why_incomplete(body.get('task'))}", records, as_of,
                                truncated=True)
                if nxt in seen or nxt == cursor:
                    return fail(f"page {page_no}: cursor repeated", records, as_of)
                seen.add(nxt)
                cursor = nxt
            return fail(f"over budget: pagination not finished after the page limit of {self._max_pages} page(s)",
                        None, as_of, over_budget=True)
        except Exception as exc:          # last line of defence: fetch must not raise
            return fail(f"unexpected {type(exc).__name__}")

    def _unattributed(self, query: dict, fail, method: str) -> SourceResult:
        """One request, no pagination: at most one record per minute of the window."""
        if set(query) != {"collection", "from", "to"}:
            return fail("unsupported query: collection mcp_unattributed with from and to")
        try:
            lo, hi = aa.parse_ts(query["from"]), aa.parse_ts(query["to"])
        except (aa.ContractError, TypeError):
            return fail("unsupported query: from and to must be RFC 3339 UTC timestamps")
        if hi < lo:
            return fail("unsupported query: to is before from")
        q = urlencode({"from": query["from"], "to": query["to"]})
        body, error = get_json(self._opener, f"{self._base}{self._unattributed_path}?{q}", self._auth,
                               timeout_s=self._timeout_s, max_bytes=self._max_bytes,
                               max_depth=self._max_depth, max_nodes=self._max_nodes)
        if error is not None:
            return fail(error, over_budget=is_over_budget(error))
        if not isinstance(body, dict):
            return fail("wrong shape: body is not an object")
        for name in ("records", "complete", "as_of"):
            if name not in body:
                return fail(f"wrong shape: missing key {name}")
        if not isinstance(body["records"], list) or type(body["complete"]) is not bool:
            return fail("wrong shape: records is not an array or complete is not a boolean")
        try:
            aa.parse_ts(body["as_of"])
        except aa.ContractError:
            return fail("wrong shape: as_of is not an RFC 3339 UTC timestamp")
        if len(body["records"]) > 100_000:
            return fail("more minute records than one read may hold", over_budget=True)
        for i, rec in enumerate(body["records"]):
            problem = unattributed_problem(rec)
            if problem is not None:
                return fail(f"wrong shape: record {i + 1} {problem}")
        if not body["complete"]:
            return fail("the enforcement point no longer holds per-minute counts for the whole window",
                        body["records"], body["as_of"], truncated=True)
        return SourceResult(records=body["records"], complete=True, error=None, as_of=body["as_of"], method=method)

    def _shape_problem(self, body: Any, wanted: str | None) -> str | None:
        if not isinstance(body, dict):
            return "body is not an object"
        for name in ("records", "complete", "next_cursor", "as_of"):
            if name not in body:
                return f"missing key {name}"
        if not isinstance(body["records"], list) or not all(isinstance(r, dict) for r in body["records"]):
            return "records is not an array of objects"
        if len(body["records"]) > self._page_limit:
            return "page longer than the requested limit"
        if type(body["complete"]) is not bool:
            return "complete is not a boolean"
        if body["next_cursor"] is not None and (not isinstance(body["next_cursor"], str) or not body["next_cursor"]):
            return "next_cursor is neither null nor a non-empty string"
        try:
            aa.parse_ts(body["as_of"])
        except aa.ContractError:
            return "as_of is not an RFC 3339 UTC timestamp"
        if wanted is not None and body["complete"] and isinstance(body.get("task"), dict) \
                and body["task"].get("state") not in (None, "tracked", "not_seen"):
            return "complete=true for a task the enforcement point says it evicted"
        for i, rec in enumerate(body["records"]):
            problem = exchange_problem(rec, wanted)
            if problem is not None:
                return f"record {i + 1} of the page {problem}"            # nothing the server sent is echoed
        return None


#: AA-050: what a read cut short by the task's own volume says (observations.read_exchanges looks for it)
OVER_TASK_CAP = "of this task's own exchange records were not kept"


def _why_incomplete(task: Any) -> str:
    """What the enforcement point says about the task whose read is not complete (AA-045). Only
    fixed words and numbers of the answer are used."""
    if isinstance(task, dict):
        state, dropped, cap = task.get("state"), task.get("dropped"), task.get("cap")
        if state == "evicted":
            return ("the enforcement point evicted this task's exchange records (it keeps a bounded number of "
                    "tasks, the least recently active leave first)")
        if state == "unknown_possibly_evicted":
            return ("the enforcement point holds no exchange record for this task and can no longer say whether "
                    "it evicted them")
        if state == "tracked" and type(dropped) is int and dropped > 0:
            return (f"{dropped} {OVER_TASK_CAP}: the task made more requests "
                    f"than the enforcement point keeps per task"
                    + (f" ({cap})" if type(cap) is int else ""))
    return "entries were dropped from its exchange log"


def unattributed_problem(rec: Any) -> str | None:
    """Why `rec` is not a per-minute count of unattributed MCP requests, or None."""
    if not isinstance(rec, dict):
        return "is not an object"
    try:
        aa.parse_ts(rec.get("minute"))
    except (aa.ContractError, TypeError):
        return "has no usable minute"
    if type(rec.get("total")) is not int or rec["total"] < 0:
        return "has no usable total"
    for name in ("by_reason", "by_version"):
        part = rec.get(name)
        if not isinstance(part, dict) or len(part) > 64 or not all(
                isinstance(k, str) and len(k) <= 80 and type(v) is int and v >= 0 for k, v in part.items()):
            return f"has no usable {name}"
    return None


def exchange_problem(rec: Any, wanted_task: str | None) -> str | None:
    """Why `rec` is not a usable `mcp_exchange` observation of the enforcement point, or None."""
    try:
        obs = aa.ExecutionObservation.from_dict(rec)
    except aa.ContractError:
        return "is not an mcp_exchange observation of the enforcement point (not an ExecutionObservation)"
    if obs.kind is not aa.ObservationKind.MCP_EXCHANGE \
            or obs.source_class is not aa.ObservationSourceClass.ENFORCEMENT_POINT:
        return "is not an mcp_exchange observation of the enforcement point"
    if wanted_task is not None and obs.task_id != wanted_task:
        return "does not match the requested task_id"
    return None
