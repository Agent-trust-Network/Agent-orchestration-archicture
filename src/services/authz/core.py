"""State and rules of the simulated authorization server. No HTTP here.

Everything is in memory behind one lock. Tokens are opaque random strings; only their SHA-256 is
kept, and only the first 8 hex characters of it are ever written to the audit list.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import secrets
import threading
from typing import Any, Callable, Mapping

import aa_contracts as aa

from .narrowing import KNOWN_CONSTRAINTS, check_narrowing, constraint_problem

ISSUER = "authz-sim"
MAX_TOKEN_TTL_S = 300
MAX_GRANT_TTL_S = 24 * 3600
_GRANT_FIELDS = {"task_id", "delegate", "audience", "permitted_actions", "max_calls", "requires_approval", "ttl_s",
                 "parent_grant_id"}
_REQUIRED_GRANT_FIELDS = {"task_id", "delegate", "audience", "permitted_actions", "ttl_s"}
_ACTION_FIELDS = {"action", "resource_type", "constraints"}

Clock = Callable[[], _dt.datetime]


def system_clock() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def token_fingerprint(token: str) -> str:
    """First 8 hex characters of the token's SHA-256. The only form of a token that is logged."""
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()[:8]


def _token_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()


class AuthzError(Exception):
    def __init__(self, status: int, error: str, detail: str = ""):
        super().__init__(error)
        self.status, self.error, self.detail = status, error, detail


def _short(text: Any, n: int = 128) -> bool:
    return isinstance(text, str) and 1 <= len(text) <= n


class AuthzCore:
    """``principals`` maps client id to ``{"kind": "human"|"agent"|"service", "secret": str}``.

    The client id is the principal id. ``verifier_id`` names the only principal allowed to read
    the audit endpoints. Root grants (no parent) may be minted only by principals of kind human.
    """

    def __init__(self, principals: Mapping[str, Mapping[str, str]], *, clock: Clock | None = None,
                 verifier_id: str = "verifier", max_token_ttl_s: int = MAX_TOKEN_TTL_S):
        if not principals:
            raise ValueError("at least one principal is required")
        self._principals: dict[str, dict[str, str]] = {}
        for pid, entry in principals.items():
            kind, secret = entry.get("kind"), entry.get("secret")
            if not _short(pid) or kind not in ("human", "agent", "service") or not isinstance(secret, str) or len(secret) < 16:
                raise ValueError("principal %r needs a kind and a secret of at least 16 characters" % (pid,))
            self._principals[pid] = {"kind": kind, "secret": secret}
        if not 1 <= max_token_ttl_s <= MAX_TOKEN_TTL_S:
            raise ValueError("max_token_ttl_s must be from 1 to %d" % MAX_TOKEN_TTL_S)
        self._clock: Clock = clock or system_clock
        self._verifier_id = verifier_id
        self._max_token_ttl_s = max_token_ttl_s
        self._lock = threading.Lock()
        self._grants: dict[str, dict[str, Any]] = {}    # grant_id -> grant dict (the DelegationGrant JSON form)
        self._meta: dict[str, dict[str, Any]] = {}      # grant_id -> calls_used, approved_by, live_token, children...
        self._order: list[str] = []                     # grant ids in issue order
        self._tokens: dict[str, dict[str, Any]] = {}    # sha256(token) -> binding
        self._task_requester: dict[str, str] = {}       # task_id -> principal that minted its first root grant
        self._events: list[dict[str, Any]] = []         # append-only

    # ---------- helpers (call with the lock held unless noted) ----------

    def authenticate(self, client_id: str, secret: str) -> str | None:
        """Constant-time check of a client secret. No lock needed: the table never changes."""
        entry = self._principals.get(client_id)
        reference = entry["secret"] if entry else secrets.token_hex(16)
        ok = hmac.compare_digest(secret.encode("utf-8", "surrogateescape"), reference.encode("utf-8"))
        return client_id if entry is not None and ok else None

    def principal(self, pid: str) -> dict[str, str]:
        return {"principal_id": pid, "kind": self._principals[pid]["kind"], "issuer": ISSUER}

    def _now(self) -> _dt.datetime:
        now = self._clock()
        if now.tzinfo is None:
            raise RuntimeError("the clock must return an aware datetime")
        return now.astimezone(_dt.timezone.utc)

    def _event(self, now: _dt.datetime, event: str, actor: str, **fields: Any) -> None:
        rec = {"seq": len(self._events) + 1, "at": aa.format_ts(now), "event": event, "actor": actor}
        rec.update({k: v for k, v in fields.items() if v is not None})
        self._events.append(rec)

    def _refuse(self, now: _dt.datetime, event: str, actor: str, status: int, error: str, detail: str = "",
                **fields: Any):
        self._event(now, event, actor, error=error, detail=detail or None, **fields)
        return AuthzError(status, error, detail)

    def _chain(self, grant_id: str) -> list[str]:
        """The grant and its ancestors, nearest first."""
        out, seen = [], set()
        cur: str | None = grant_id
        while cur is not None and cur not in seen and cur in self._grants:
            out.append(cur)
            seen.add(cur)
            cur = self._grants[cur].get("parent_grant_id")
        return out

    def _state(self, grant_id: str, now: _dt.datetime) -> str:
        """'active', or why not: revoked, grant_expired, not_yet_valid. Looks at ancestors too."""
        stamp = aa.format_ts(now)
        for gid in self._chain(grant_id):
            g = self._grants[gid]
            if g.get("revoked_at") is not None:
                return "revoked"
            if stamp >= g["expires_at"]:
                return "grant_expired"
            if stamp < g["not_before"]:
                return "not_yet_valid"
        return "active"

    def _approved(self, grant_id: str) -> bool:
        return all(self._meta[gid]["approved_by"] is not None
                   for gid in self._chain(grant_id) if self._grants[gid].get("requires_approval"))

    def _live_token(self, grant_id: str, now: _dt.datetime) -> dict[str, Any] | None:
        key = self._meta[grant_id]["live_token"]
        tok = self._tokens.get(key) if key else None
        return tok if tok is not None and now < tok["expires_at"] else None

    # ---------- POST /grants ----------

    def _validate_grant_body(self, body: Any) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise ValueError("body must be an object")
        extra = set(body) - _GRANT_FIELDS
        if extra:
            raise ValueError("unknown fields: %s" % sorted(extra))
        missing = _REQUIRED_GRANT_FIELDS - set(body)
        if missing:
            raise ValueError("missing fields: %s" % sorted(missing))
        if not _short(body["task_id"]):
            raise ValueError("task_id must be a string of 1 to 128 characters")
        if not _short(body["audience"]):
            raise ValueError("audience must be a string of 1 to 128 characters")
        delegate = body["delegate"]
        if isinstance(delegate, dict):
            if set(delegate) - {"principal_id", "kind", "issuer"} or "principal_id" not in delegate:
                raise ValueError("delegate must be a principal id or a Principal object")
            did = delegate["principal_id"]
            if did in self._principals:
                if delegate.get("kind", self._principals[did]["kind"]) != self._principals[did]["kind"]:
                    raise ValueError("delegate kind does not match the registered principal")
                if delegate.get("issuer", ISSUER) != ISSUER:
                    raise ValueError("delegate issuer is not this server")
        else:
            did = delegate
        if not isinstance(did, str) or did not in self._principals:
            raise ValueError("delegate is not a principal known to this server")
        actions = body["permitted_actions"]
        if not isinstance(actions, list) or not 1 <= len(actions) <= 32:
            raise ValueError("permitted_actions must be a list of 1 to 32 entries")
        seen, clean = set(), []
        for entry in actions:
            if not isinstance(entry, dict) or set(entry) - _ACTION_FIELDS:
                raise ValueError("each permitted action is {action, resource_type, constraints?}")
            if not _short(entry.get("action")) or not _short(entry.get("resource_type")):
                raise ValueError("action and resource_type must be non-empty strings")
            key = (entry["action"], entry["resource_type"])
            if key in seen:
                raise ValueError("duplicate permitted action %s on %s" % key)
            seen.add(key)
            item: dict[str, Any] = {"action": entry["action"], "resource_type": entry["resource_type"]}
            if "constraints" in entry:
                cons = entry["constraints"]
                if not isinstance(cons, dict):
                    raise ValueError("constraints must be an object")
                for k, v in cons.items():
                    problem = constraint_problem(k, v) if k in KNOWN_CONSTRAINTS else None
                    if problem:
                        raise ValueError(problem)
                item["constraints"] = aa.ensure_json(cons)
            clean.append(item)
        out: dict[str, Any] = {"task_id": body["task_id"], "audience": body["audience"], "delegate_id": did,
                               "permitted_actions": clean}
        if "max_calls" in body:
            if type(body["max_calls"]) is not int or body["max_calls"] < 1:
                raise ValueError("max_calls must be an integer of at least 1")
            out["max_calls"] = body["max_calls"]
        if "requires_approval" in body:
            if type(body["requires_approval"]) is not bool:
                raise ValueError("requires_approval must be a boolean")
            out["requires_approval"] = body["requires_approval"]
        if type(body["ttl_s"]) is not int or not 1 <= body["ttl_s"] <= MAX_GRANT_TTL_S:
            raise ValueError("ttl_s must be an integer from 1 to %d" % MAX_GRANT_TTL_S)
        out["ttl_s"] = body["ttl_s"]
        if "parent_grant_id" in body and body["parent_grant_id"] is not None:
            if not _short(body["parent_grant_id"]):
                raise ValueError("parent_grant_id must be a string")
            out["parent_grant_id"] = body["parent_grant_id"]
        return out

    def mint_grant(self, caller: str, body: Any) -> dict[str, Any]:
        with self._lock:
            now = self._now()
            task_hint = body.get("task_id") if isinstance(body, dict) and isinstance(body.get("task_id"), str) else None
            try:
                req = self._validate_grant_body(body)
            except (ValueError, aa.ContractError) as e:
                raise self._refuse(now, "grant_refused", caller, 400, "invalid_request", str(e)[:300],
                                   task_id=task_hint[:128] if task_hint else None)
            parent_id = req.get("parent_grant_id")
            grant: dict[str, Any] = {
                "grant_id": aa.new_id("grant"),
                "parent_grant_id": parent_id,
                "task_id": req["task_id"],
                "delegator": self.principal(caller),
                "delegate": self.principal(req["delegate_id"]),
                "audience": req["audience"],
                "permitted_actions": req["permitted_actions"],
            }
            if "max_calls" in req:
                grant["max_calls"] = req["max_calls"]
            grant["requires_approval"] = req.get("requires_approval", False)
            grant["not_before"] = aa.format_ts(now)
            grant["expires_at"] = aa.format_ts(now + _dt.timedelta(seconds=req["ttl_s"]))
            grant["revoked_at"] = None

            def refuse(status, error, detail):
                return self._refuse(now, "grant_refused", caller, status, error, detail, task_id=req["task_id"],
                                    parent_grant_id=parent_id)

            if parent_id is None:
                if self._principals[caller]["kind"] != "human":
                    raise refuse(403, "not_requester", "only a requester (a principal of kind human) may mint a root grant")
                owner = self._task_requester.get(req["task_id"])
                if owner is not None and owner != caller:
                    raise refuse(403, "not_requester", "this task belongs to another requester")
            else:
                parent = self._grants.get(parent_id)
                if parent is None:
                    raise refuse(404, "unknown_grant", "parent grant not found")
                if parent["delegate"]["principal_id"] != caller:
                    raise refuse(403, "not_narrower", "delegate_chain: only the parent grant's delegate may mint a child")
                state = self._state(parent_id, now)
                if state != "active":
                    raise refuse(403, "not_narrower", "parent_state: the parent grant is %s" % state)
                problem = check_narrowing(parent, grant)
                if problem:
                    raise refuse(403, "not_narrower", "%s: %s" % problem)
            aa.DelegationGrant.from_dict(grant)  # the record must satisfy the shared contract
            self._grants[grant["grant_id"]] = grant
            self._meta[grant["grant_id"]] = {"calls_used": 0, "approved_by": None, "approved_at": None,
                                             "live_token": None, "redemptions": 0, "children": []}
            self._order.append(grant["grant_id"])
            if parent_id is None:
                self._task_requester.setdefault(req["task_id"], caller)
            else:
                self._meta[parent_id]["children"].append(grant["grant_id"])
            self._event(now, "grant_issued", caller, grant_id=grant["grant_id"], task_id=grant["task_id"],
                        parent_grant_id=parent_id, delegate=req["delegate_id"])
            return {"grant": dict(grant)}

    # ---------- POST /token ----------

    def redeem(self, caller: str, body: Any) -> dict[str, Any]:
        with self._lock:
            now = self._now()
            ok = (isinstance(body, dict) and set(body) == {"grant_type", "grant_id", "audience"}
                  and body["grant_type"] == "grant_redemption" and _short(body["grant_id"]) and _short(body["audience"]))
            if not ok:
                raise self._refuse(now, "token_refused", caller, 400, "invalid_request",
                                   'body must be {grant_type:"grant_redemption", grant_id, audience}')
            gid = body["grant_id"]
            grant = self._grants.get(gid)
            if grant is None:
                raise self._refuse(now, "token_refused", caller, 404, "unknown_grant", grant_id=gid)

            def refuse(status, error, detail=""):
                return self._refuse(now, "token_refused", caller, status, error, detail, grant_id=gid,
                                    task_id=grant["task_id"])

            if grant["delegate"]["principal_id"] != caller:
                raise refuse(403, "not_delegate", "only the grant's delegate may redeem it")
            if body["audience"] != grant["audience"]:
                raise refuse(403, "wrong_audience", "the grant is for another audience")
            state = self._state(gid, now)
            if state != "active":
                raise refuse(403, "grant_" + state if state == "revoked" else state)
            if self._live_token(gid, now) is not None:
                raise refuse(409, "token_already_live", "this grant already has a live token")
            lifetime = min(_dt.timedelta(seconds=self._max_token_ttl_s),
                           aa.parse_ts(grant["expires_at"]) - now)
            token = secrets.token_urlsafe(32)
            key = _token_key(token)
            expires_at = now + lifetime
            self._tokens[key] = {"grant_id": gid, "principal_id": caller, "audience": grant["audience"],
                                 "issued_at": now, "expires_at": expires_at}
            meta = self._meta[gid]
            meta["live_token"] = key
            meta["redemptions"] += 1
            self._event(now, "token_issued", caller, grant_id=gid, task_id=grant["task_id"],
                        token_fp=key[:8], redemption=meta["redemptions"], expires_at=aa.format_ts(expires_at))
            return {"access_token": token, "expires_in": max(1, int(lifetime.total_seconds())), "grant_id": gid}

    # ---------- POST /introspect ----------

    def introspect(self, caller: str, body: Any) -> dict[str, Any]:
        with self._lock:
            now = self._now()
            if not isinstance(body, dict) or set(body) != {"token"} or not isinstance(body["token"], str) or not body["token"]:
                raise AuthzError(400, "invalid_request", "body must be {token}")
            key = _token_key(body["token"])
            tok = self._tokens.get(key)

            def inactive(reason: str, known: bool):
                self._event(now, "introspect_inactive", caller, reason=reason, token_fp=key[:8],
                            grant_id=tok["grant_id"] if tok and known else None)
                out: dict[str, Any] = {"active": False, "reason": reason}
                if tok and known:
                    # Addition to interfaces section 1 (see README): lets the audience attribute its denial.
                    out.update(grant_id=tok["grant_id"], task_id=self._grants[tok["grant_id"]]["task_id"],
                               principal=self.principal(tok["principal_id"]))
                return out

            if tok is None:
                return inactive("unknown_token", False)
            if caller != tok["audience"]:
                return inactive("wrong_audience", False)  # tells a non-audience caller nothing else
            state = self._state(tok["grant_id"], now)
            if state != "active":
                return inactive(state, True)
            if now >= tok["expires_at"]:
                return inactive("token_expired", True)
            gid = tok["grant_id"]
            return {"active": True, "principal": self.principal(tok["principal_id"]), "grant": dict(self._grants[gid]),
                    "task_id": self._grants[gid]["task_id"], "calls_used": self._meta[gid]["calls_used"],
                    "approved": self._approved(gid)}  # "approved" is an addition, see README

    # ---------- POST /grants/{id}/revoke, /approve, /calls; GET /grants/{id} ----------

    def revoke(self, caller: str, grant_id: str) -> dict[str, Any]:
        with self._lock:
            now = self._now()
            grant = self._grants.get(grant_id)
            if grant is None:
                raise self._refuse(now, "revoke_refused", caller, 404, "unknown_grant", grant_id=grant_id[:128])
            requester = self._task_requester.get(grant["task_id"])
            if caller not in (grant["delegator"]["principal_id"], requester):
                raise self._refuse(now, "revoke_refused", caller, 403, "not_authorized",
                                   "only the delegator or the task's requester may revoke", grant_id=grant_id,
                                   task_id=grant["task_id"])
            stamp = aa.format_ts(now)
            revoked, stack = [], [grant_id]
            while stack:
                gid = stack.pop()
                stack.extend(self._meta[gid]["children"])
                if self._grants[gid].get("revoked_at") is None:
                    self._grants[gid]["revoked_at"] = stamp
                    revoked.append(gid)
                    self._event(now, "grant_revoked", caller, grant_id=gid, task_id=self._grants[gid]["task_id"],
                                cascade_from=grant_id if gid != grant_id else None)
            return {"grant_id": grant_id, "revoked": sorted(revoked), "revoked_at": grant["revoked_at"]}

    def approve(self, caller: str, grant_id: str) -> dict[str, Any]:
        with self._lock:
            now = self._now()
            grant = self._grants.get(grant_id)
            if grant is None:
                raise self._refuse(now, "approve_refused", caller, 404, "unknown_grant", grant_id=grant_id[:128])

            def refuse(status, error, detail=""):
                return self._refuse(now, "approve_refused", caller, status, error, detail, grant_id=grant_id,
                                    task_id=grant["task_id"])

            if self._principals[caller]["kind"] != "human":
                raise refuse(403, "not_human", "only a principal of kind human may approve")
            if not grant.get("requires_approval"):
                raise refuse(409, "approval_not_required")
            state = self._state(grant_id, now)
            if state != "active":
                raise refuse(409, "grant_not_active", state)
            meta = self._meta[grant_id]
            if meta["approved_by"] is None:
                meta["approved_by"], meta["approved_at"] = caller, aa.format_ts(now)
                self._event(now, "grant_approved", caller, grant_id=grant_id, task_id=grant["task_id"])
            return {"grant_id": grant_id, "approved": True, "approved_by": meta["approved_by"],
                    "approved_at": meta["approved_at"]}

    def count_call(self, caller: str, grant_id: str) -> dict[str, Any]:
        """Count one allowed call against the grant and every ancestor that has a budget. Atomic."""
        with self._lock:
            now = self._now()
            grant = self._grants.get(grant_id)
            if grant is None:
                raise self._refuse(now, "call_refused", caller, 404, "unknown_grant", grant_id=grant_id[:128])

            def refuse(status, error, detail=""):
                return self._refuse(now, "call_refused", caller, status, error, detail, grant_id=grant_id,
                                    task_id=grant["task_id"])

            if caller != grant["audience"]:
                raise refuse(403, "not_audience", "only the grant's audience may report calls")
            state = self._state(grant_id, now)
            if state != "active":
                raise refuse(409, "grant_not_active", state)
            chain = self._chain(grant_id)
            for gid in chain:
                limit = self._grants[gid].get("max_calls")
                if limit is not None and self._meta[gid]["calls_used"] >= limit:
                    raise refuse(409, "call_budget_exhausted", "max_calls %d reached on %s" % (limit, gid))
            for gid in chain:
                self._meta[gid]["calls_used"] += 1
            used = self._meta[grant_id]["calls_used"]
            self._event(now, "call_counted", caller, grant_id=grant_id, task_id=grant["task_id"], calls_used=used)
            return {"grant_id": grant_id, "calls_used": used, "max_calls": grant.get("max_calls")}

    def grant_task(self, caller: str, grant_id: str) -> dict[str, Any]:
        """Addition to interfaces section 1: the audience may ask which task a grant belongs to."""
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None:
                raise AuthzError(404, "unknown_grant")
            if caller != grant["audience"]:
                raise AuthzError(403, "not_audience")
            return {"grant_id": grant_id, "task_id": grant["task_id"]}

    # ---------- audit (verifier only) ----------

    def _require_verifier(self, caller: str) -> None:
        if caller != self._verifier_id:
            raise AuthzError(403, "not_verifier", "the audit endpoints take the verifier's credential only")

    def audit_grants(self, caller: str, task_id: str | None = None) -> dict[str, Any]:
        self._require_verifier(caller)
        with self._lock:
            records = [dict(self._grants[g]) for g in self._order
                       if task_id is None or self._grants[g]["task_id"] == task_id]
            return {"records": records, "complete": True, "as_of": aa.format_ts(self._now())}

    def audit_events(self, caller: str, task_id: str | None = None) -> dict[str, Any]:
        self._require_verifier(caller)
        with self._lock:
            records = [dict(e) for e in self._events if task_id is None or e.get("task_id") == task_id]
            return {"records": records, "complete": True, "as_of": aa.format_ts(self._now())}

    def events(self) -> list[dict[str, Any]]:
        """In-process copy of the append-only audit list (tests and the harness)."""
        with self._lock:
            return [dict(e) for e in self._events]


class ManualClock:
    """A clock for tests and the harness: starts at the real time and moves only when told to."""

    def __init__(self, start: _dt.datetime | None = None):
        self._now = start or system_clock()
        self._lock = threading.Lock()

    def __call__(self) -> _dt.datetime:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now += _dt.timedelta(seconds=seconds)
