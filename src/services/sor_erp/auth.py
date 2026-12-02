"""Caller authentication interface for the ERP write API.

This module is the single plug point for ticket AA-008. The write listener calls
``validator.validate(token, action, resource)`` on every request and takes the
record stamps only from the ``CallerContext`` it returns.
"""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

PO_CREATE = "po.create"
PO_SUBMIT = "po.submit"
PO_CANCEL = "po.cancel"
PO_READ = "po.read"
ACTIONS = (PO_CREATE, PO_SUBMIT, PO_CANCEL, PO_READ)


@dataclass(frozen=True)
class CallerContext:
    """Who is calling, as established by the validator. The only source of stamps."""

    principal_id: str
    grant_id: str
    task_id: str


class Denied(Exception):
    """Raised by a validator to refuse a request.

    ``reason`` is a short machine code written to the denials table.
    ``status`` is the HTTP status to return: 401 (who are you) or 403 (not allowed).
    """

    def __init__(self, reason: str, status: int = 403):
        super().__init__(reason)
        self.reason = str(reason)
        self.status = status if status in (401, 403) else 403


class TokenValidator(ABC):
    """Checks a bearer token for one action on one resource.

    ``action`` is one of ``ACTIONS``.
    ``resource`` is a mapping with ``type`` ("purchase_order") and ``po_id``
    (None on create). On create it also carries, when the body supplies usable
    values, ``vendor_id``, ``currency`` and ``total_minor``. For an existing
    order it carries ``exists`` and, when it exists, ``vendor_id``, ``currency``,
    ``total_minor``, ``status`` and ``stamped_grant_id``. These attributes are
    unvalidated request data offered for policy evaluation.

    Return a ``CallerContext`` to allow. Raise ``Denied(reason)`` to refuse.
    Any other exception, or any other return value, is treated as a refusal.
    Implementations must be safe to call from several threads.
    """

    @abstractmethod
    def validate(self, token: str, action: str, resource: Mapping[str, Any]) -> CallerContext:
        raise NotImplementedError


class StaticTokenValidator(TokenValidator):
    """Fixed table of tokens, for tests and local runs. Not a real authorization server.

    ``tokens`` maps each token to
    ``{"principal_id": ..., "grant_id": ..., "task_id": ..., "actions": [...]}``.
    """

    def __init__(self, tokens: Mapping[str, Mapping[str, Any]]):
        table: dict[str, tuple[CallerContext, frozenset[str]]] = {}
        for token, entry in tokens.items():
            if not isinstance(token, str) or not token:
                raise ValueError("token must be a non-empty string")
            actions: Iterable[str] = entry.get("actions", ())
            unknown = set(actions) - set(ACTIONS)
            if unknown:
                raise ValueError("unknown actions: %s" % sorted(unknown))
            ctx = CallerContext(entry["principal_id"], entry["grant_id"], entry["task_id"])
            table[token] = (ctx, frozenset(actions))
        self._table = table

    def validate(self, token: str, action: str, resource: Mapping[str, Any]) -> CallerContext:
        entry = self._table.get(token)
        if entry is None:
            raise Denied("unknown_token", status=401)
        ctx, actions = entry
        if action not in actions:
            raise Denied("action_not_allowed", status=403)
        return ctx


class DenyAllValidator(TokenValidator):
    """Default when nothing is configured: every write-API request is refused."""

    def validate(self, token: str, action: str, resource: Mapping[str, Any]) -> CallerContext:
        raise Denied("unknown_token", status=401)


def token_fingerprint(token: str | None) -> str | None:
    """First 8 hex characters of the SHA-256 of the token. The token itself is never stored."""
    if token is None:
        return None
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()[:8]


def is_valid_context(ctx: Any) -> bool:
    return (
        isinstance(ctx, CallerContext)
        and all(isinstance(v, str) and v for v in (ctx.principal_id, ctx.grant_id, ctx.task_id))
    )
