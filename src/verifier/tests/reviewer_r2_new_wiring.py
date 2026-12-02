"""Run a round-2 review script UNMODIFIED with the engine configured the AA-034 way.

    .venv/bin/python verifier/tests/reviewer_r2_new_wiring.py r2_d_decision_log [case ...]

The review scripts (docs/review/scripts-02) build the engine as it was built before AA-034: no
decision source, the decision log handed over in the VerificationContext. Run as they are, the
authorization conclusion is therefore `not_establishable (decision_source_not_configured)` in
every case, which says nothing about the controls. This runner changes two things in memory
and nothing on disk:

  * real stack (`Stack.engine`): the engine also gets an `HttpDecisionSource` on the testbed's
    decision-log audit endpoint with the verifier credential, as harness/e2e/run_e2e.py does.
    Whatever the script passes as `decisions` in the context is then only the caller's view;
  * fake world (an engine built without a decision source): the decisions the script puts in the
    context are served by a `FakeDecisionSource`, i.e. they are taken to be what the enforcement
    point logged, incomplete if the script says so. That is what those cases meant before.

Not a test (unittest discovery does not collect it). Exit code is the script's own."""
from __future__ import annotations

import pathlib
import runpy
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "docs" / "review" / "scripts-02"
for p in (str(SCRIPTS), str(ROOT / "harness" / "e2e"), str(ROOT / "verifier"), str(ROOT / "contracts"), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

import aa_verifier  # noqa: E402
from aa_verifier import EngineConfig, FakeDecisionSource, HttpDecisionSource  # noqa: E402

_Real = aa_verifier.VerificationEngine


class NewWiring(_Real):
    def __init__(self, registry, sources, **kw):
        sources = list(sources)
        kw["decision_sources"] = list(kw.get("decision_sources", ()))
        self._args = (registry, sources, kw)
        super().__init__(registry, sources, **kw)

    def verify(self, context):
        registry, sources, kw = self._args
        if kw["decision_sources"]:
            return super().verify(context)
        config = kw.get("config") or EngineConfig()
        log = FakeDecisionSource(list(context.decisions), as_of=context.completed_at,
                                 pep_id=config.expected_pep_id or "erp-mcp",
                                 mode="ok" if context.decisions_complete else "incomplete")
        return _Real(registry, sources, **dict(kw, decision_sources=[log])).verify(context)


aa_verifier.VerificationEngine = NewWiring           # before the scripts import the name

import _common02  # noqa: E402


def _engine(self, registry, **cfg_over):
    import aa_contracts as aa
    tb = self.tb
    cfg = dict(write_actions=_common02.WRITE_ACTIONS, expected_pep_id=_common02.PEP)
    cfg.update(cfg_over)
    return NewWiring(
        registry, [aa_verifier.HttpAuditSource(_common02.SOURCE, tb.erp_audit_url, tb.erp_audit_token)],
        grant_source=aa_verifier.HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]),
        decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token,
                                             pep_id=cfg["expected_pep_id"] or _common02.PEP)],
        verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
        config=EngineConfig(**cfg))


_common02.Stack.engine = _engine

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    name = sys.argv[1]
    sys.argv = [str(SCRIPTS / f"{name}.py")] + sys.argv[2:]
    runpy.run_path(sys.argv[0], run_name="__main__")
