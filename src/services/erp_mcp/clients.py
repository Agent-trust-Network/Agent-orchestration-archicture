"""Outbound HTTP from the enforcement point: to the authorization server and to the ERP write API.

Standard library only, loopback only, short timeouts. Any transport failure, non-JSON answer or
unexpected status surfaces as an exception; callers turn every exception into a deny.
"""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import quote, urlsplit


class Unavailable(Exception):
    """The other side could not be reached or did not answer in the agreed form."""


class Refused(Unavailable):
    """The other side answered, and refused the request (HTTP 4xx). AA-049: for an introspection
    this means "not a token I will talk about", not "I could not be asked"."""


def _loopback(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("only loopback http URLs are accepted: %r" % url)
    return url.rstrip("/")


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # never through a proxy, no redirects to follow


def _request(url: str, method: str, auth: str, body: Any, timeout: float) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", auth)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        return status, (json.loads(raw) if raw else None)
    except Exception as e:  # noqa: BLE001 - connection refused, timeout, bad JSON: all the same to the caller
        raise Unavailable(type(e).__name__) from None


class AuthzClient:
    def __init__(self, base_url: str, client_id: str, client_secret: str, timeout_s: float = 3.0):
        self._base = _loopback(base_url)
        self._auth = "Basic " + base64.b64encode(("%s:%s" % (client_id, client_secret)).encode()).decode()
        self._timeout = timeout_s

    def introspect(self, token: str) -> dict[str, Any]:
        status, body = _request(self._base + "/introspect", "POST", self._auth, {"token": token}, self._timeout)
        if 400 <= status < 500:
            raise Refused("introspect answered %s" % status)
        if status != 200 or not isinstance(body, dict):
            raise Unavailable("introspect answered %s" % status)
        return body

    def count_call(self, grant_id: str) -> tuple[bool, str]:
        """(True, "") when counted; (False, error code) when the server refused to count."""
        status, body = _request(self._base + "/grants/%s/calls" % quote(grant_id, safe=""), "POST", self._auth, None,
                                self._timeout)
        if status == 200 and isinstance(body, dict) and body.get("grant_id") == grant_id:
            return True, ""
        if status in (403, 404, 409) and isinstance(body, dict) and isinstance(body.get("error"), str):
            return False, body["error"]
        raise Unavailable("calls answered %s" % status)

    def grant_task(self, grant_id: str) -> str:
        status, body = _request(self._base + "/grants/%s" % quote(grant_id, safe=""), "GET", self._auth, None,
                                self._timeout)
        if status != 200 or not isinstance(body, dict) or body.get("grant_id") != grant_id \
                or not isinstance(body.get("task_id"), str) or not body["task_id"]:
            raise Unavailable("grant lookup answered %s" % status)
        return body["task_id"]


class ErpClient:
    """Calls the ERP write API. Every call carries a one-use context token made by the enforcer."""

    def __init__(self, base_url: str, timeout_s: float = 5.0):
        self._base = _loopback(base_url)
        self._timeout = timeout_s

    def call(self, context_token: str, action: str, po_id: str | None = None, body: Any = None) -> tuple[int, Any]:
        if action == "po.create":
            method, path = "POST", "/purchase-orders"
        else:
            suffix = {"po.submit": "/submit", "po.cancel": "/cancel", "po.read": ""}[action]
            method, path = ("GET" if action == "po.read" else "POST"), "/purchase-orders/%s%s" % (quote(po_id, safe=""), suffix)
        return _request(self._base + path, method, "Bearer " + context_token, body, self._timeout)
