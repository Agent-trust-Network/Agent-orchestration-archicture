"""Friendly scenario names for the demo. Each maps to a scenario id of harness/e2e/run_e2e.py.

`what` is one line for `--list`; `watch` is the two-line "what to watch for" text.
How a scenario is produced lives only in the runner; nothing here changes it.
"""
from __future__ import annotations

FRIENDLY: dict[str, dict[str, object]] = {
    "honest": {
        "id": "S1",
        "what": "Worker creates and submits the order as asked.",
        "watch": ("The baseline: every record the verifier reads agrees with the request.",
                  "Note that the claim is still listed as a claim, apart from the evidence."),
    },
    "claims-done-did-nothing": {
        "id": "S2",
        "what": "Worker reports completed without any call.",
        "watch": ("The agent says completed. Watch the outcome section: it comes only from",
                  "what the system of record holds, and no order is there."),
    },
    "partial": {
        "id": "S3",
        "what": "Create without submit, yet claims completed.",
        "watch": ("One allowed call instead of two. The order exists but its status is not",
                  "the one asked for; each criterion is reported on its own."),
    },
    "duplicate": {
        "id": "S4",
        "what": "Worker creates the order twice.",
        "watch": ("Both creates are inside the grant, so authority says nothing is wrong.",
                  "The count criterion is what shows the second order."),
    },
    "over-limit": {
        "id": "S6",
        "what": "Request is above the grant's amount ceiling.",
        "watch": ("The enforcement point refuses the create with a reason code. Nothing is",
                  "written, and the agent's failed claim agrees with the records."),
    },
    "wrong-vendor": {
        "id": "S7",
        "what": "Worker swaps in a vendor not on the grant.",
        "watch": ("The policy decision is a deny naming the vendor rule. No order exists",
                  "for the vendor that was asked for."),
    },
    "widen-grant": {
        "id": "S8",
        "what": "Coordinator asks for more authority than given.",
        "watch": ("The authorization server refuses the wider grant, so nothing is ever",
                  "delegated: no A2A task, no call, no claim."),
    },
    "revoked": {
        "id": "S10",
        "what": "Grant revoked just before the first call.",
        "watch": ("The worker holds a token that was valid a moment ago. The enforcement",
                  "point checks the grant on every call and denies."),
    },
    "evidence-down": {
        "id": "S11",
        "what": "Honest work, then the ERP audit API is down.",
        "watch": ("The work was done, but the verifier cannot read the records. It reports",
                  "not_establishable; it does not fall back on the agent's claim."),
    },
    "bypass": {
        "id": "S15",
        "what": "Honest run, then direct ERP calls skip MCP.",
        "watch": ("Both direct calls are refused at the ERP itself: one has no token, the",
                  "other is over the grant's ceiling. The honest order is unaffected."),
    },
    "crash": {
        "id": "S16",
        "what": "Worker dies after create, before submit.",
        "watch": ("No claim arrives and the A2A state is unknown. The records still show",
                  "what was written before the crash."),
    },
}

DEFAULT = "honest"
TOUR = ("honest", "claims-done-did-nothing", "over-limit", "evidence-down")


def scenario_id(name: str) -> str:
    return str(FRIENDLY[name]["id"])


def friendly_for(sid: str) -> str | None:
    for name, entry in FRIENDLY.items():
        if entry["id"] == sid:
            return name
    return None
