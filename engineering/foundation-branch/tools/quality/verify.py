#!/usr/bin/env python3
"""The one verification command. Prints one line per expected suite, always, and a final result line.

    tools/quality/verify.sh --fast [OUT_DIR]   quick local feedback. Partial by definition: never exits 0.
    AA_BASE=<target> tools/quality/verify.sh [OUT_DIR]   full run: release-candidate evidence for one commit.

A full run exits 0 only when: the tree is clean; AA_BASE is an ancestor of HEAD and not HEAD itself; both gates
pass against AA_BASE; every suite in SUITES ran, exited 0, reported at least its recorded number of tests and
no more skips than recorded; no test directory exists that SUITES does not list; and the adversarial pack
returned exactly the recorded state. Nothing is retried, skipped or quarantined. A full pass is evidence about
one commit on one machine. It is not an independent security review and not authority to merge or release.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
PY = str(ROOT / ".venv" / "bin" / "python")
# name: (tests directory or file, minimum tests, skips allowed, slow, required on every line of work)
# The minimum is the count recorded when the suite last ran green (or, for the two suites that are red on the
# trunk, the count that ran). Lowering a number here is a change to the gate and needs a reviewer.
SUITES = {
    "contracts": ("contracts/tests", 64, 0, False, True),
    "services_sor_erp": ("services/sor_erp/tests", 73, 0, False, True),
    "services_authz": ("services/authz/tests", 51, 0, False, True),
    "services_erp_mcp": ("services/erp_mcp/tests", 96, 0, True, True),
    "agents_coordinator_py": ("agents/coordinator_py/tests", 52, 0, True, True),
    "verifier": ("verifier/tests", 500, 0, True, True),
    "cli": ("cli/tests", 31, 0, False, True),
    "e2e": ("harness/e2e/tests", 4, 0, True, True),
    # arrive with cp/* and ea/*; the 7 skips are the Gitea slice, which needs a lab that no longer exists
    "control_plane": ("control_plane/tests", 88, 7, False, False),
    "external_assurance": ("external_assurance/tests", 66, 0, False, False),
}
WORKER_MIN = 29
SUITE_TIMEOUT_S = 3 * 3600
# A change to any of these changes what this command checks, so the run that contains it cannot vouch for it.
GATE_PATHS = ("tools/quality", ".github", ".gitignore", "uv.lock", "pyproject.toml", "agents/worker_ts/package-lock.json",
              "CLAUDE.md", ".claude")
# Suites get no PYTHON* variables from the caller. -P is passed on the command line only: tests start child
# processes such as `python -m cli` that rely on the working directory, so it must not be inherited.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False).stdout.strip()


class Run:
    def __init__(self, out: pathlib.Path, fast: bool):
        self.out, self.fast, self.failed, self.not_run = out, fast, 0, 0
        self.summary = out / "summary.txt"

    def line(self, text: str) -> None:
        print(text, flush=True)
        with self.summary.open("a") as f:
            f.write(text + "\n")

    def fail(self, name: str, why: str) -> None:
        self.failed += 1
        self.line(f"{name} FAIL {why}")

    def skip(self, name: str, why: str) -> None:
        self.not_run += 1
        self.line(f"{name} NOT RUN ({why})")

    def execute(self, name: str, argv: list[str], cwd: pathlib.Path = ROOT) -> tuple[int | None, str, int]:
        start = time.monotonic()
        log = self.out / f"{name}.log"
        try:
            with log.open("w") as f:
                rc = subprocess.run(argv, cwd=cwd, env=ENV, stdout=f, stderr=subprocess.STDOUT,
                                    timeout=SUITE_TIMEOUT_S, check=False).returncode
        except subprocess.TimeoutExpired:
            rc = None
        return rc, log.read_text(errors="replace"), round(time.monotonic() - start)

    def gate(self, name: str, script: str, base: str) -> None:
        rc, text, secs = self.execute(name, [PY, "-P", f"tools/quality/{script}", "--base", base])
        last = text.strip().splitlines()[-1] if text.strip() else "no output"
        if rc == 0:
            self.line(f"{name} PASS secs={secs} :: {last}")
        else:
            self.fail(name, f"exit={rc} secs={secs} :: {last}")

    def unittest(self, name: str) -> None:
        path, minimum, skips_allowed, slow, required = SUITES[name]
        target = ROOT / path
        if not target.is_dir() or not list(target.glob("test_*.py")):
            if required:
                self.fail(name, f"no tests at {path}")
            else:
                self.line(f"{name} ABSENT (not on this line of work)")
            return
        if self.fast and slow:
            return self.skip(name, "--fast")
        if name == "cli" and not worker_ready():
            return self.skip(name, "needs the worker: cd agents/worker_ts && npm ci --ignore-scripts")
        rc, text, secs = self.execute(name, [PY, "-P", "-m", "unittest", "discover", "-s", path, "-t", "."])
        ran = re.findall(r"^Ran (\d+) tests? in ", text, re.M)
        verdict = re.findall(r"^(OK|FAILED)(?: \((.*)\))?$", text, re.M)
        count = int(ran[-1]) if ran else None
        detail = verdict[-1][1] if verdict else ""
        skipped = int((re.search(r"skipped=(\d+)", detail) or [0, 0])[1])
        facts = f"exit={rc} secs={secs} ran={count} skipped={skipped} {('(' + detail + ')') if detail else ''}".strip()
        if rc is None:
            self.fail(name, f"timed out after {SUITE_TIMEOUT_S} s")
        elif rc != 0 or not verdict or verdict[-1][0] != "OK":
            self.fail(name, facts)
        elif count is None or count < minimum:
            self.fail(name, f"{facts} :: fewer than the {minimum} tests recorded for this suite")
        elif skipped > skips_allowed:
            self.fail(name, f"{facts} :: more than the {skips_allowed} skips recorded for this suite")
        else:
            self.line(f"{name} PASS {facts}")

    def worker(self) -> None:
        if not worker_ready():
            return self.skip("worker_ts", "no node_modules: cd agents/worker_ts && npm ci --ignore-scripts")
        files = sorted(str(p.relative_to(ROOT / "agents/worker_ts")) for p in (ROOT / "agents/worker_ts/test").glob("*.test.ts"))
        rc, text, secs = self.execute("worker_ts", ["node", "--test", *files], cwd=ROOT / "agents/worker_ts")
        n = {k: int(v) for k, v in re.findall(r"^ℹ (tests|pass|fail|skipped|cancelled|todo) (\d+)$", text, re.M)}
        facts = f"exit={rc} secs={secs} tests={n.get('tests')} pass={n.get('pass')} fail={n.get('fail')} skipped={n.get('skipped')}"
        ok = (rc == 0 and n.get("tests", 0) >= WORKER_MIN and n.get("pass") == n.get("tests") and not n.get("fail")
              and not n.get("skipped") and not n.get("cancelled") and not n.get("todo"))
        self.line(f"worker_ts PASS {facts}") if ok else self.fail("worker_ts", facts)

    def smoke(self) -> None:
        rc, _, secs = self.execute("smoke_erp_verifier", [PY, "-P", "harness/integration/smoke_erp_verifier.py"])
        (self.line(f"smoke_erp_verifier PASS exit=0 secs={secs} (exit code only; the script prints no count)")
         if rc == 0 else self.fail("smoke_erp_verifier", f"exit={rc} secs={secs}"))

    def adversarial(self) -> None:
        """The pack exits 1 on the trunk by design, so its exit code proves nothing. Compare what it returned."""
        if self.fast:
            return self.skip("adversarial_pack", "--fast")
        if not worker_ready():
            return self.skip("adversarial_pack", "needs the worker")
        run_dir = self.out / "adversarial-run"
        rc, _, secs = self.execute("adversarial_pack", [PY, "-P", "harness/adversarial/run_adversarial.py", "--out", str(run_dir)])
        expected = json.loads((ROOT / "tools/quality/adversarial-expected.json").read_text())["cases"]
        try:
            got = {c["case"]: {"observed": c["observed"], "false_acceptances": c["score"]["false_acceptances"],
                               "mismatches": c["score"]["mismatches"], "harness_error": c["harness_error"]}
                   for c in json.loads((run_dir / "results.json").read_text())["cases"]}
        except (OSError, ValueError, KeyError, TypeError) as e:
            return self.fail("adversarial_pack", f"exit={rc} secs={secs} no usable results.json ({type(e).__name__})")
        differ = sorted(k for k in set(expected) | set(got) if expected.get(k) != got.get(k))
        facts = f"exit={rc} secs={secs} cases={len(got)}"
        if differ or len(got) != len(expected):
            self.fail("adversarial_pack", f"{facts} :: differs from the recorded state in {differ}")
        else:
            self.line(f"adversarial_pack PASS {facts} :: identical to the recorded state "
                      f"(which includes documented-limit false acceptances; see docs/engineering/VERIFY.md)")


def worker_ready() -> bool:
    return (ROOT / "agents/worker_ts/node_modules/.package-lock.json").is_file() and shutil.which("node") is not None


def unlisted_test_dirs() -> list[str]:
    listed = {v[0] for v in SUITES.values()} | {"agents/worker_ts/test"}
    found = set()
    for path in git("ls-files").splitlines():
        parts = pathlib.PurePosixPath(path).parts
        for i, part in enumerate(parts[:-1]):
            if part in ("tests", "test") and parts[-1].startswith("test_") and parts[-1].endswith(".py"):
                found.add("/".join(parts[:i + 1]))
    return sorted(d for d in found if d not in listed and not d.startswith(("docs/", "spikes/", "research/", "harness/aa055_recon/")))


def missing_references() -> list[str]:
    """Backticked repository paths in the operating instructions that do not exist in this tree.

    A path that lives on another line of work is written on a line that says so (` on `branch``); those are skipped.
    """
    tops = {pathlib.PurePosixPath(p).parts[0] for p in git("ls-files").splitlines()}
    docs = [d for d in git("ls-files", "CLAUDE.md", ".claude", "docs/engineering/OPERATING_MODEL.md").splitlines()
            if d.endswith(".md")]
    missing = []
    for doc in docs:
        for number, text in enumerate((ROOT / doc).read_text(errors="replace").splitlines(), 1):
            if re.search(r" on `[a-z]+/[\w.*-]+`", text):
                continue
            for token in re.findall(r"`([\w.@/-]+)`", text):
                path = token.rstrip("/")
                if "/" in path and path.split("/")[0] in tops and not (ROOT / path).exists():
                    missing.append(f"{doc}:{number} names {token}")
    return missing


def main() -> int:
    args = sys.argv[1:]
    fast = "--fast" in args
    rest = [a for a in args if a != "--fast"]
    if any(a.startswith("-") for a in rest) or len(rest) > 1:
        print("usage: verify.sh [--fast] [OUT_DIR]")
        return 2
    if os.path.realpath(sys.executable) != os.path.realpath(PY) or not sys.flags.safe_path:
        print("run through tools/quality/verify.sh (it uses .venv/bin/python -P); no .venv: uv sync --frozen")
        return 2
    head = git("rev-parse", "HEAD")
    out = pathlib.Path(rest[0]) if rest else ROOT / "runs" / f"verify-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{head[:8]}"
    if out.exists() and any(out.iterdir()):
        print(f"refusing to reuse {out}: it is not empty")
        return 2
    out.mkdir(parents=True, exist_ok=True)
    run = Run(out, fast)
    dirty = len(git("status", "--porcelain").splitlines())
    base = os.environ.get("AA_BASE", "")
    run.line(f"commit {head} dirty={dirty} base={base or '(none)'} mode={'fast-PARTIAL' if fast else 'full'}")
    node = shutil.which("node")
    run.line(f"env {sys.version.split()[0]}, node {subprocess.run([node, '--version'], capture_output=True, text=True).stdout.strip() if node else 'absent'}, {' '.join(os.uname()[i] for i in (0, 2, 4))}")
    if not fast:
        base_commit = git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}") if base else ""
        if dirty:
            run.fail("tree", f"{dirty} uncommitted or untracked paths: a full run is evidence for a commit, not for a working tree")
        if not base_commit:
            run.fail("base", "AA_BASE must name the revision this change will merge into")
        elif base_commit == head or subprocess.run(["git", "merge-base", "--is-ancestor", base_commit, head], cwd=ROOT).returncode != 0:
            run.fail("base", f"AA_BASE {base} is HEAD itself or not an ancestor of HEAD")
    gate_base = base or "HEAD"
    gate_diff = git("diff", "--name-only", gate_base, "HEAD", "--", *GATE_PATHS).splitlines() if not fast else []
    gate_note = (f" GATE FILES CHANGED since base ({len(gate_diff)}): this run cannot vouch for them; the founder reads that diff."
                 if gate_diff else "")
    run.gate("frozen_check", "frozen_check.py", gate_base)
    run.gate("lint_ratchet", "lint_ratchet.py", gate_base)
    for ref in missing_references():
        run.fail("reference", f"{ref}, which does not exist")
    for extra in unlisted_test_dirs():
        run.fail("unlisted_suite", f"{extra} has tests that this command does not run")
    for name in SUITES:
        if name != "e2e":
            run.unittest(name)
    run.worker()
    run.smoke()
    run.unittest("e2e")
    run.adversarial()
    if fast:
        run.line(f"result: PARTIAL (--fast): {run.failed} failed, {run.not_run} not run. Not evidence for a merge. Logs in {out}")
        return 1
    if run.failed or run.not_run:
        run.line(f"result: FAIL: {run.failed} failed, {run.not_run} not run, at {head}.{gate_note} Logs in {out}")
        return 1
    run.line(f"result: FULL PASS at {head} against {base}.{gate_note} Logs in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
