"""Intent registry. The requester registers a TaskIntent directly; nothing an agent supplies
can add, replace or weaken criteria afterwards.

Since AA-046 the requester may register, together with the intent, WHICH worker the task is
delegated to: the worker's A2A URL and its principal id (`ExpectedWorker`). The verifier observes
that server and no other, and checks the records the worker does not control against that
principal. Like the intent, the registration is immutable, is never taken from the coordinator,
the worker or the caller's context, and is hashed into what the report shows
(`expected_worker_sha256=<hex>` in `limits`). Contract v0.1 has no field for it, so it is a side
record keyed by task id (proposed: `TaskIntent.expected_worker`)."""
from __future__ import annotations

import ipaddress
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import aa_contracts as aa


class RegistryError(Exception):
    """Registration refused, or the task has no registered intent."""


#: loopback host names in normal form (AA-051): different servers to the verifier, which never
#: resolves a name; a card that names one while the registration names another is not "another
#: server" but cannot be shown to be this one either
LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "[::1]", "::1"})


def normal_a2a_url(url: Any) -> str:
    """`scheme://host:port/path` with the default port spelled out and no trailing slash, so that
    two spellings of one server compare equal. ValueError for anything that is not a plain http(s) URL.

    The one rule (AA-051, review R5-05), used for the registration, for the observer's own URL
    (`A2AObserver.base_url`) and for the URLs an agent card announces: scheme and host in lower
    case; the default port (80, 443) spelled out; an IPv6 address in its compressed form; the path
    kept as written except a trailing slash; nothing resolved, so `localhost` and `127.0.0.1` name
    different servers. Register the URL the worker announces in its card."""
    if not isinstance(url, str) or not url or any(c in url for c in "\r\n\t "):
        raise ValueError("the A2A URL must be a non-empty string without whitespace")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("the A2A URL is not a URL") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("the A2A URL must be an http or https URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("the A2A URL must carry no credentials, query or fragment")
    host = parts.hostname.lower()
    if ":" in host:
        try:
            host = ipaddress.IPv6Address(host).compressed
        except ValueError:
            raise ValueError("the A2A URL names an IPv6 host that is not an address") from None
        host = f"[{host}]"
    return f"{parts.scheme}://{host}:{port or {'http': 80, 'https': 443}[parts.scheme]}{parts.path.rstrip('/')}"


@dataclass(frozen=True)
class ExpectedWorker:
    """Whom the requester says the task is delegated to."""
    a2a_url: str
    principal_id: str

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "a2a_url", normal_a2a_url(self.a2a_url))
        except ValueError as exc:
            raise RegistryError(str(exc)) from None
        # control and format characters are refused; anything else is the authorization server's
        # business, and the text report escapes every character outside printable ASCII
        if not isinstance(self.principal_id, str) or not self.principal_id or len(self.principal_id) > 200 \
                or any(unicodedata.category(ch).startswith("C") for ch in self.principal_id):
            raise RegistryError("the worker's principal_id must be 1 to 200 characters without control characters")

    def to_dict(self) -> dict[str, str]:
        return {"a2a_url": self.a2a_url, "principal_id": self.principal_id}

    @classmethod
    def from_dict(cls, data: Any) -> "ExpectedWorker":
        if not isinstance(data, dict) or set(data) != {"a2a_url", "principal_id"}:
            raise RegistryError('expected worker: expected {"a2a_url": .., "principal_id": ..}')
        return cls(a2a_url=data["a2a_url"], principal_id=data["principal_id"])


def worker_sha256(task_id: str, worker: ExpectedWorker) -> str:
    return aa.canonical_sha256({"task_id": task_id, "expected_worker": worker.to_dict()})


class IntentRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._intents: dict[str, tuple[aa.TaskIntent, str]] = {}
        self._workers: dict[str, tuple[ExpectedWorker, str]] = {}

    def register(self, intent: aa.TaskIntent, expected_worker: ExpectedWorker | dict | None = None) -> str:
        """Register and return the sha256 of the intent's canonical JSON.

        Identical content for an already registered task_id is idempotent; different content is
        refused. Criterion ids must be unique within the intent. `expected_worker` (AA-046): the
        worker the requester delegates the task to; once registered for a task it cannot be
        replaced, and it can be added to an intent registered without one only once."""
        if not isinstance(intent, aa.TaskIntent):
            raise RegistryError("register() takes an aa_contracts.TaskIntent")
        if isinstance(expected_worker, dict):
            expected_worker = ExpectedWorker.from_dict(expected_worker)
        if expected_worker is not None and not isinstance(expected_worker, ExpectedWorker):
            raise RegistryError("expected_worker must be an ExpectedWorker")
        ids = [c.criterion_id for c in intent.acceptance_criteria]
        if len(set(ids)) != len(ids):
            raise RegistryError("criterion_id values must be unique within an intent")
        try:
            digest = aa.canonical_sha256(intent)
        except aa.ContractError as exc:
            raise RegistryError(f"intent cannot be canonicalised: {exc}") from None
        with self._lock:
            existing = self._intents.get(intent.task_id)
            if existing is not None and existing[1] != digest:
                raise RegistryError(f"task {intent.task_id!r} is already registered with different content")
            held = self._workers.get(intent.task_id)
            if expected_worker is not None and held is not None and held[0] != expected_worker:
                raise RegistryError(f"task {intent.task_id!r} is already registered with another expected worker")
            if existing is None:
                self._intents[intent.task_id] = (intent, digest)
            if expected_worker is not None and held is None:
                self._workers[intent.task_id] = (expected_worker, worker_sha256(intent.task_id, expected_worker))
        return digest

    def get(self, task_id: str) -> aa.TaskIntent:
        with self._lock:
            entry = self._intents.get(task_id)
        if entry is None:
            raise RegistryError(f"no intent registered for task {task_id!r}")
        return entry[0]

    def sha256(self, task_id: str) -> str:
        self.get(task_id)
        with self._lock:
            return self._intents[task_id][1]

    def expected_worker(self, task_id: str) -> ExpectedWorker | None:
        """The worker the requester registered for the task, or None."""
        with self._lock:
            entry = self._workers.get(task_id)
        return entry[0] if entry else None

    def expected_worker_sha256(self, task_id: str) -> str | None:
        with self._lock:
            entry = self._workers.get(task_id)
        return entry[1] if entry else None
