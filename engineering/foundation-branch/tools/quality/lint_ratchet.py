#!/usr/bin/env python3
"""Lint ratchet: fail when a (file, rule) pair has more findings than the committed baseline.

Existing reviewed code is not reformatted or rewritten to satisfy a linter. The baseline records what is there
today; a change may not add to it.

What is linted: every Python file git tracks (`*.py`, `*.pyw`), passed to ruff by name, so no ignore file,
exclude setting, suppression comment or directory name takes a file out. Only top-level `docs/` and `spikes/`
are left out. A tracked symbolic link is refused, because code behind one would not be linted.

What the base comparison adds (base defaults to HEAD; a full verify run requires AA_BASE): against the base
revision's baseline, no (file, rule) allowance may rise, no rule may be removed, and a finding may appear under a
new path only as a recorded move of a file that no longer exists. A changed ruff version or rule set cannot be
compared, so it fails unless AA_REBASELINE_ACK names the base commit: a deliberate, visible act for a reviewer.

Not seen: Python in files with other extensions, code built with exec/compile from strings beyond rule S102,
an alias such as `E = Exception`, TypeScript. This script runs from the tree it checks; see frozen_check.py.

    python tools/quality/lint_ratchet.py [--base REF]
    python tools/quality/lint_ratchet.py --update [--moved NEW=OLD ...]
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import NoReturn

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASELINE = pathlib.Path(__file__).with_name("lint-baseline.json")
REL = BASELINE.relative_to(ROOT).as_posix()
# F/E9: dead or broken code. E722/BLE001/S110/S112: swallowed errors. S102/S602/S605: exec and shell.
# S301/S506: unsafe deserialization. B904: lost exception context. AA001 (ours): contextlib.suppress of
# Exception or BaseException, which ruff has no rule for.
RULES = "F,E9,E722,BLE001,S110,S112,S102,S602,S605,S301,S506,B904"
OWN_RULES = ("AA001",)
SKIP_TOP_LEVEL = ("docs/", "spikes/")
SUPPRESS = re.compile(r"\bsuppress\(\s*(?:[\w.]+\s*,\s*)*(?:Base)?Exception\b")


def fail(message: str) -> NoReturn:
    print(f"lint ratchet FAILED: {message}")
    sys.exit(1)


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)


def tracked_python() -> list[str]:
    listing = git("ls-files", "-s", "-z").stdout.split("\0")
    files = []
    for entry in listing:
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        if path.startswith(SKIP_TOP_LEVEL) or "/node_modules/" in f"/{path}":
            continue
        if meta.startswith("120000"):
            fail(f"tracked symbolic link {path}: code behind a link is not linted; remove it or add the real files")
        if path.endswith((".py", ".pyw")) and (ROOT / path).is_file():
            files.append(path)
    return files


def findings(ruff: str) -> tuple[str, dict[str, int]]:
    version = subprocess.run([ruff, "--version"], capture_output=True, text=True, check=True).stdout.strip()
    files = tracked_python()
    counts: collections.Counter[str] = collections.Counter()
    for start in range(0, len(files), 400):
        proc = subprocess.run(
            [ruff, "check", "--isolated", "--ignore-noqa", "--select", RULES, "--output-format", "json", "--no-cache",
             "--", *files[start:start + 400]], cwd=ROOT, capture_output=True, text=True, check=False)
        if proc.returncode not in (0, 1):
            fail(f"ruff exit {proc.returncode}: {proc.stderr.strip()[:300]}")
        for item in json.loads(proc.stdout):
            rel = pathlib.Path(item["filename"]).resolve().relative_to(ROOT).as_posix()
            counts[f"{rel}::{item['code']}"] += 1
    for rel in files:
        hits = len(SUPPRESS.findall((ROOT / rel).read_text(errors="replace")))
        if hits and rel != pathlib.Path(__file__).resolve().relative_to(ROOT).as_posix():
            counts[f"{rel}::AA001"] += hits
    return version, dict(sorted(counts.items()))


def read_baseline(text: str, where: str) -> dict:
    try:
        data = json.loads(text)
        ok = (isinstance(data["ruff"], str) and isinstance(data["rules"], str) and isinstance(data["counts"], dict)
              and isinstance(data.get("moves", {}), dict)
              and all(isinstance(v, int) and v > 0 for v in data["counts"].values()))
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        fail(f"{where} is not a baseline (counts must be positive integers)")
    data.setdefault("moves", {})
    return data


def base_baseline(ref: str) -> tuple[str, dict | None]:
    resolved = git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if resolved.returncode != 0 or not ref:
        fail(f"base revision {ref!r} cannot be resolved")
    commit = resolved.stdout.strip()
    if not git("ls-tree", "--name-only", commit, "--", REL).stdout.strip():
        return commit, None
    return commit, read_baseline(git("show", f"{commit}:{REL}").stdout, f"the baseline at {ref}")


def rule_set(rules: str) -> set[str]:
    return set(rules.split(",")) | set(OWN_RULES)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    parser.add_argument("--base", default=None, metavar="REF")
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--moved", nargs="*", default=[], metavar="NEW=OLD")
    args = parser.parse_args()
    version, current = findings(os.environ.get("RUFF", "ruff"))
    if args.update:
        moves = dict(read_baseline(BASELINE.read_text(), REL)["moves"]) if BASELINE.is_file() else {}
        moves.update(dict(m.split("=", 1) for m in args.moved))
        moves = {new: old for new, old in moves.items() if any(k.startswith(new + "::") for k in current)}
        BASELINE.write_text(json.dumps({"ruff": version, "rules": RULES, "moves": dict(sorted(moves.items())),
                                        "counts": current}, indent=1) + "\n")
        print(f"baseline written: {sum(current.values())} findings in {len(current)} (file, rule) pairs")
        return 0
    if args.moved:
        fail("--moved is only for --update")
    if BASELINE.is_symlink() or not BASELINE.is_file():
        fail(f"{REL} is missing or is a symbolic link")
    mine = read_baseline(BASELINE.read_text(), REL)
    if mine["ruff"] != version:
        fail(f"ruff version differs: baseline {mine['ruff']!r}, installed {version!r}")
    if mine["rules"] != RULES:
        fail("rule set changed; regenerate the baseline with --update")
    problems, notes = [], []
    for key, now in sorted(current.items()):
        was = mine["counts"].get(key, 0)
        if now > was:
            problems.append(f"NEW       {key}: {was} -> {now}")
    for key, was in sorted(mine["counts"].items()):
        if current.get(key, 0) < was:
            problems.append(f"STALE     {key}: baseline allows {was}, found {current.get(key, 0)}; lower it with --update")
    base = "HEAD" if args.base is None else args.base
    commit, before = base_baseline(base)
    if before is None:
        trunk = json.loads(BASELINE.with_name("frozen-manifest.json").read_text())["introduced_after"]
        if commit != trunk:
            fail(f"base revision {base} ({commit[:12]}) has no baseline and is not the recorded trunk commit {trunk[:12]}")
        notes.append(f"base {base} is the recorded trunk commit, which has no baseline: every allowance is new and "
                     f"a reviewer must read {REL}")
    elif before["ruff"] != mine["ruff"] or rule_set(before["rules"]) != rule_set(mine["rules"]):
        removed = sorted(rule_set(before["rules"]) - rule_set(mine["rules"]))
        if removed:
            problems.append(f"BASELINE  rules removed since {base}: {','.join(removed)}")
        if os.environ.get("AA_REBASELINE_ACK") != commit:
            problems.append(f"BASELINE  ruff version or rule set changed since {base}, so allowances cannot be compared; "
                            f"a reviewer who has read the new baseline sets AA_REBASELINE_ACK={commit}")
        else:
            notes.append(f"re-baseline acknowledged for base {commit[:12]}: allowances NOT compared with the base")
    else:
        at_base = set(git("ls-tree", "-r", "--name-only", commit).stdout.splitlines())
        here = set(git("ls-files").stdout.splitlines())
        for key, allowed in sorted(mine["counts"].items()):
            path, code = key.split("::")
            was = before["counts"].get(key, 0)
            if allowed <= was:
                continue
            old = mine["moves"].get(path)
            if path not in at_base and old and old not in here and before["counts"].get(f"{old}::{code}", 0) >= allowed:
                notes.append(f"moved     {old} -> {path}: {code} x{allowed} carried over")
                continue
            problems.append(f"BASELINE  {key}: allowance raised {was} -> {allowed} since {base}")
    for line in notes + problems:
        print(line)
    total = sum(current.values())
    if problems:
        print(f"lint ratchet FAILED: {len(problems)} problems; total now {total}")
        return 1
    print(f"lint ratchet ok: {total} findings, none above baseline ({sum(mine['counts'].values())}), base {base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
