import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

import aa_contracts as aa
from aa_verifier.cli import main

from . import REPO_ROOT, fake_worker, helpers as h
from .stub_server import CLIENT_ID, CLIENT_SECRET, TOKEN, StubAudit


def context_json():
    return {"task_id": h.TASK,
            "decisions": {"records": [h.decision().to_dict()], "complete": True},
            "observations": [o.to_dict() for o in h.lifecycle() + [h.claim("completed")]],
            "started_at": h.T_NOT_BEFORE, "completed_at": h.T_COMPLETED, "expected_a2a_version": "1.0"}


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = pathlib.Path(self.tmp.name)

    def write(self, name, obj):
        p = self.dir / name
        p.write_text(obj if isinstance(obj, str) else json.dumps(obj))
        return str(p)

    def files(self, stub, sources=None, ctx=None):
        token = self.write("audit.token", TOKEN + "\n")
        secret = self.write("verifier.secret", CLIENT_SECRET + "\n")
        default_sources = {"sources": [{"source_id": h.SOURCE, "type": "http_audit", "base_url": stub.base_url,
                                        "token_file": token}],
                           "grant_source": {"source_id": h.AUTHZ, "type": "http_grants", "base_url": stub.base_url,
                                            "client_id": CLIENT_ID, "secret_file": secret},
                           "decision_source": {"source_id": h.PEP_AUDIT, "type": "http_decisions",
                                               "base_url": stub.base_url, "token_file": token},
                           "expected_pep_id": h.PEP}
        return ["verify", "--intent", self.write("intent.json", h.intent().to_dict()),
                "--context", self.write("context.json", ctx or context_json()),
                "--sources", self.write("sources.json", sources or default_sources)]

    def call(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_prints_a_valid_json_report(self):
        # AA-058: an honest authorization server records the call the allow was counted for
        with StubAudit([h.record()], grants=[h.grant()], decisions=[h.decision()],
                       events=h.counted([h.decision()])) as stub:
            code, out, err = self.call(self.files(stub))
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        aa.validate(report, "AssuranceReport")
        self.assertEqual({r["status"] for r in report["outcome"]["results"]}, {"verified"})
        self.assertEqual(report["authorization"]["conclusion"], "within_authority")
        # AA-019: the context file's observations (a perfect lifecycle, labelled observed_by_verifier) establish nothing
        self.assertEqual(report["protocol"]["conclusion"], "not_establishable")
        self.assertNotIn(TOKEN, out + err)

    def protocol_sources(self, stub, worker, *, expected_worker="default", **over):
        """AA-046: `expected_worker` is the requester's registration, a file of its own; "default"
        registers the fake worker's URL with the happy-path principal, None registers none."""
        files = self.files(stub)
        if expected_worker == "default":
            expected_worker = {"a2a_url": worker.url, "principal_id": h.WORKER["principal_id"]}
        if expected_worker is not None:
            files += ["--expected-worker", self.write("expected_worker.json", expected_worker)]
        sources = json.loads(pathlib.Path(files[files.index("--sources") + 1]).read_text())
        sources["a2a_observer"] = {"base_url": worker.url,
                                   "token_file": self.write("observer.token", fake_worker.OBSERVER_TOKEN + "\n")}
        sources["exchange_source"] = {"source_id": h.PEP_EXCHANGES, "type": "http_mcp_exchanges",
                                      "base_url": stub.base_url, "token_file": "audit.token"}
        sources.update(over)
        files[files.index("--sources") + 1] = self.write("sources.json", sources)
        return files

    def test_protocol_section_from_the_declared_observer_and_exchange_source(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[h.decision()], exchanges=[h.exchange()]) as stub, \
                fake_worker.FakeWorker(h.TASK) as worker:
            code, out, err = self.call(self.protocol_sources(stub, worker))
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["protocol"]["conclusion"], "conformant", report["protocol"])
            self.assertNotIn("fail", {c["result"] for c in report["protocol"]["checks"]})
            self.assertEqual(report["claim"]["claimed_state"], "completed")
            self.assertNotIn(fake_worker.OBSERVER_TOKEN, out + err)
            code, out, err = self.call(self.protocol_sources(stub, worker, expected_mcp_version="2025-11-25"))
            self.assertEqual(json.loads(out)["protocol"]["conclusion"], "nonconformant")
            # AA-046: without the requester's registration, or with another server registered, nothing is observed
            before = len(worker.requests)
            for registered in (None, {"a2a_url": "http://127.0.0.1:9", "principal_id": h.WORKER["principal_id"]}):
                code, out, err = self.call(self.protocol_sources(stub, worker, expected_worker=registered))
                self.assertEqual(code, 0, err)
                report = json.loads(out)
                self.assertEqual(report["protocol"]["conclusion"], "not_establishable")
                self.assertEqual({c["check"]: c["result"] for c in report["protocol"]["checks"]}[
                    "observed_server_registered_by_requester"], "not_checked")
            self.assertEqual(len(worker.requests), before)
            for registered in ({"a2a_url": worker.url}, {"a2a_url": "ftp://x", "principal_id": "w"}, ["w"]):
                code, out, err = self.call(self.protocol_sources(stub, worker, expected_worker=registered))
                self.assertEqual((code, out), (2, ""), registered)
            for bad in ({"a2a_observer": {"base_url": worker.url}}, {"a2a_observer": {"base_url": "http://example.com",
                                                                                      "token_file": "observer.token"}},
                        {"exchange_source": {"source_id": "x", "type": "http_audit", "base_url": stub.base_url,
                                             "token_file": "audit.token"}},
                        {"a2a_observer": {"base_url": worker.url, "token_file": "observer.token", "token": "inline"}},
                        {"expected_a2a_version": 1}):
                code, out, err = self.call(self.protocol_sources(stub, worker, **bad))
                self.assertEqual((code, out), (2, ""), bad)

    def test_exit_code_does_not_encode_a_verdict(self):
        with StubAudit([], grants=[h.grant()], decisions=[h.decision()]) as stub:
            code, out, _ = self.call(self.files(stub))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["outcome"]["results"][0]["status"], "contradicted")

    def test_text_and_evidence_out(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[h.decision()]) as stub:
            ev = str(self.dir / "evidence.json")
            code, out, _ = self.call(self.files(stub) + ["--text", "--evidence-out", ev])
        self.assertEqual(code, 0)
        self.assertIn("OUTCOME", out)
        for item in json.loads(pathlib.Path(ev).read_text())["evidence"]:
            aa.validate(item["item"], "EvidenceItem")
            self.assertIn("as_of", item)

    def test_fa_sources_file_cannot_carry_inline_records(self):
        with StubAudit([], grants=[h.grant()], decisions=[h.decision()]) as stub:
            token = self.write("audit.token", TOKEN)
            bad_sources = [
                {"sources": [{"source_id": h.SOURCE, "type": "fake", "records": [h.record()]}]},
                {"sources": [{"source_id": h.SOURCE, "type": "http_audit", "base_url": stub.base_url,
                              "token_file": token, "records": [h.record()]}]},
                {"sources": [{"source_id": h.SOURCE, "type": "http_audit", "base_url": stub.base_url,
                              "token": TOKEN}]},
                {"sources": [{"source_id": h.SOURCE, "type": "inline", "collections": {h.COLL: [h.record()]}}]},
                {"sources": [], "records": [h.record()]},
                {"sources": [{"source_id": h.SOURCE, "type": "http_audit", "base_url": "http://example.com",
                              "token_file": token}]},
                [h.record()],
            ]
            for sources in bad_sources:
                with self.subTest(sources=str(sources)[:60]):
                    code, out, err = self.call(self.files(stub, sources=sources))
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertTrue(err)

    def test_fa_context_file_cannot_carry_criteria_or_records(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[h.decision()]) as stub:
            for extra in ({"acceptance_criteria": h.criteria()[:1]}, {"records": [h.record()]},
                          {"evidence": []}, {"intent": h.intent().to_dict()}):
                ctx = dict(context_json(), **extra)
                with self.subTest(extra=list(extra)):
                    code, out, err = self.call(self.files(stub, ctx=ctx))
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")

    def test_context_for_another_task_is_refused(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[h.decision()]) as stub:
            code, out, err = self.call(self.files(stub, ctx=dict(context_json(), task_id="task-0002")))
        self.assertEqual(code, 2)

    def test_malformed_inputs_exit_2_without_traceback(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[h.decision()]) as stub:
            argv = self.files(stub)
            pathlib.Path(argv[2]).write_text("{not json")
            code, out, err = self.call(argv)
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def test_documented_invocation_runs_as_a_module(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[h.decision()]) as stub:
            argv = self.files(stub)
            env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(REPO_ROOT / "contracts"),
                                                               str(REPO_ROOT / "verifier")]))
            proc = subprocess.run([sys.executable, "-m", "aa_verifier", *argv], capture_output=True, text=True,
                                  env=env, cwd=str(REPO_ROOT), timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        aa.validate(json.loads(proc.stdout), "AssuranceReport")


if __name__ == "__main__":
    unittest.main()
