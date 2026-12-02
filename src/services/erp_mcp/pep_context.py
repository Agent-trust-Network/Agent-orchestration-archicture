"""The enforcement point's own channel to the ERP: a signed, single-use caller context.

The ERP's validator interface receives only ``(token, action, resource)``. So the "service
credential plus on-behalf-of context" is carried in the bearer token itself:

    pepctx.<base64url(JSON claim)>.<base64url(HMAC-SHA256(service key, "pepctx." + first part))>

The claim names the caller the enforcement point established (principal, grant, task), the one
action and resource it decided on, the decision id, an expiry a few seconds ahead and a random
nonce. The validator accepts it only if the MAC verifies under the service key, the action and
resource match what the ERP is actually being asked to do, it has not expired and the nonce has
not been seen. The service key is 32 random bytes created at start-up and held only by the
enforcement point and the validator; a worker never sees it, so it cannot make or alter a context.
Worker tokens are ``secrets.token_urlsafe`` strings and contain no dot, so they can never be
taken for a context.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
from typing import Any, Mapping

PREFIX = "pepctx."
TTL_S = 30.0
_MAX_LEN = 4096


class ContextRefused(Exception):
    def __init__(self, why: str, replayed: bool = False):
        super().__init__(why)
        self.why, self.replayed = why, replayed


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def _mac(key: bytes, blob: str) -> bytes:
    return hmac.new(key, (PREFIX + blob).encode("ascii"), hashlib.sha256).digest()


def looks_like_context(token: str) -> bool:
    return token.startswith(PREFIX)


class ContextSigner:
    def __init__(self, service_key: bytes, pep_id: str):
        if not isinstance(service_key, bytes) or len(service_key) < 32:
            raise ValueError("the service key must be at least 32 random bytes")
        self._key, self._pep_id = service_key, pep_id
        self._seen: dict[str, float] = {}       # nonce -> expiry (epoch seconds)
        self._lock = threading.Lock()

    def sign(self, caller: Mapping[str, str], action: str, po_id: str | None, binding: Mapping[str, Any] | None,
             decision_id: str, now: float) -> str:
        claim = {"v": 1, "iss": self._pep_id, "principal_id": caller["principal_id"], "grant_id": caller["grant_id"],
                 "task_id": caller["task_id"], "action": action, "po_id": po_id,
                 "binding": dict(binding) if binding is not None else None, "decision_id": decision_id,
                 "exp": now + TTL_S, "nonce": secrets.token_hex(16)}
        blob = _b64(json.dumps(claim, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return PREFIX + blob + "." + _b64(_mac(self._key, blob))

    def verify(self, token: str, action: str, resource: Mapping[str, Any], now: float) -> dict[str, str]:
        """Returns ``{principal_id, grant_id, task_id}`` or raises ``ContextRefused``."""
        if len(token) > _MAX_LEN:
            raise ContextRefused("too long")
        parts = token[len(PREFIX):].split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ContextRefused("not two parts")
        blob, mac_text = parts
        try:
            mac = _unb64(mac_text)
        except Exception:
            raise ContextRefused("MAC is not base64url") from None
        # The MAC is checked before a single byte of the claim is parsed.
        if not hmac.compare_digest(mac, _mac(self._key, blob)):
            raise ContextRefused("MAC does not verify")
        try:
            claim = json.loads(_unb64(blob))
        except Exception:
            raise ContextRefused("claim is not JSON") from None
        if not isinstance(claim, dict) or claim.get("v") != 1 or claim.get("iss") != self._pep_id:
            raise ContextRefused("wrong version or issuer")
        exp = claim.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool) or not now < exp <= now + TTL_S + 1:
            raise ContextRefused("expired or not from this clock")
        if claim.get("action") != action or claim.get("po_id") != resource.get("po_id"):
            raise ContextRefused("issued for another action or order")
        if action == "po.create":
            binding = claim.get("binding")
            if not isinstance(binding, dict) or any(
                    type(binding.get(k)) is not type(resource.get(k)) or binding.get(k) != resource.get(k)
                    or resource.get(k) is None for k in ("vendor_id", "currency", "total_minor")):
                raise ContextRefused("issued for another order body")
        caller = {k: claim.get(k) for k in ("principal_id", "grant_id", "task_id")}
        if not all(isinstance(v, str) and v for v in caller.values()):
            raise ContextRefused("caller incomplete")
        nonce = claim.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise ContextRefused("no nonce")
        with self._lock:
            for old in [n for n, e in self._seen.items() if e < now - 5]:
                del self._seen[old]
            if nonce in self._seen:
                raise ContextRefused("already used", replayed=True)
            self._seen[nonce] = exp
        return caller
