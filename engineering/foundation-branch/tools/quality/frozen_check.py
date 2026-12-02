#!/usr/bin/env python3
"""Frozen-evidence check: pre-registered criteria, kept first runs and committed reviews must not change.

The manifest lists every frozen file with its sha256, and every frozen directory. The check fails when
  - a listed file is missing, differs, or is reached through a symbolic link at any level;
  - a frozen directory on disk holds a file the manifest does not list (ignored files included; only
    `__pycache__` directories are skipped);
  - the manifest dropped or re-hashed an entry, or dropped a directory, that the base revision's manifest had;
  - the base revision cannot be resolved, or has no manifest and is not the one commit recorded as the trunk
    that preceded the manifest (`introduced_after`).

`--base` defaults to HEAD, which catches uncommitted edits only. A change is checked against the revision it will
merge into: `tools/quality/verify.sh` requires AA_BASE for a full run. What no version of this script can do:
it runs from the tree it checks, so a change to this file or to the manifest passes its own check. That needs a
reviewer who reads the diff (decision D-F2); the last line printed says exactly how the manifest differs from base.

    python tools/quality/frozen_check.py [--base REF]
    python tools/quality/frozen_check.py --add PATH [PATH...]   # freeze new files or directories; never re-hashes
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
from typing import NoReturn

ROOT = pathlib.Path(__file__).resolve().parents[2]
MANIFEST = pathlib.Path(__file__).with_name("frozen-manifest.json")
REL = MANIFEST.relative_to(ROOT).as_posix()
SKIP_DIRS = {"__pycache__"}


def fail(message: str) -> NoReturn:
    print(f"frozen check FAILED: {message}")
    sys.exit(1)


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse(text: str, where: str, trunk: str | None = None) -> dict:
    """`trunk` is given only for a base revision's manifest written before `introduced_after` existed."""
    try:
        data = json.loads(text)
        files, dirs, after = data["files"], data["dirs"], data.get("introduced_after", trunk)
        ok = (isinstance(files, dict) and files and isinstance(dirs, list) and isinstance(after, str) and len(after) == 40
              and all(isinstance(k, str) and isinstance(v, str) and len(v) == 64 for k, v in files.items())
              and all(isinstance(d, str) for d in dirs))
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        fail(f"{where} is not a manifest (needs introduced_after, a list of dirs and a non-empty map of files)")
    return {"introduced_after": after, "dirs": dirs, "files": files}


def load() -> dict:
    if MANIFEST.is_symlink() or not MANIFEST.is_file():
        fail(f"{REL} is missing or is a symbolic link")
    return parse(MANIFEST.read_text(), REL)


def through_symlink(rel: str) -> bool:
    """True when any component of the path, including the last, is a symbolic link."""
    path = ROOT
    for part in pathlib.PurePosixPath(rel).parts:
        path = path / part
        if path.is_symlink():
            return True
    return False


def files_on_disk(directory: str) -> list[str]:
    """Every file physically under a directory. Symbolic links are listed, never followed."""
    found = []
    for dirpath, dirnames, filenames in os.walk(ROOT / directory, followlinks=False):
        here = pathlib.Path(dirpath)
        for name in list(dirnames):
            if name in SKIP_DIRS:
                dirnames.remove(name)
            elif (here / name).is_symlink():
                found.append((here / name).relative_to(ROOT).as_posix())
        found += [(here / name).relative_to(ROOT).as_posix() for name in filenames]
    return sorted(found)


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)


def base_manifest(ref: str, introduced_after: str) -> dict | None:
    """The manifest at REF, or None only when REF is exactly the recorded trunk commit that preceded it."""
    resolved = git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if resolved.returncode != 0 or not ref:
        fail(f"base revision {ref!r} cannot be resolved")
    commit = resolved.stdout.strip()
    if git("ls-tree", "--name-only", commit, "--", REL).stdout.strip():
        shown = git("show", f"{commit}:{REL}")
        if shown.returncode != 0:
            fail(f"cannot read the manifest at {ref}")
        return parse(shown.stdout, f"the manifest at {ref}", trunk=introduced_after)
    if commit != introduced_after:
        fail(f"base revision {ref} ({commit[:12]}) has no manifest and is not the recorded trunk commit "
             f"{introduced_after[:12]}; a base without a manifest would switch the comparison off")
    return None


def add(paths: list[str]) -> int:
    manifest = load()
    files, dirs = manifest["files"], set(manifest["dirs"])
    for raw in paths:
        target = ROOT / raw
        rel_target = pathlib.PurePosixPath(os.path.relpath(target, ROOT)).as_posix()
        if rel_target.startswith("..") or not target.exists():
            fail(f"not a path inside the repository: {raw}")
        if through_symlink(rel_target):
            fail(f"refusing to freeze through a symbolic link: {raw}")
        if target.is_dir():
            dirs.add(rel_target)
            found = files_on_disk(rel_target)
        else:
            found = [rel_target]
        if not found:
            fail(f"no files under: {raw}")
        for rel in found:
            path = ROOT / rel
            if path.is_symlink():
                fail(f"refusing to freeze a symbolic link: {rel}")
            if rel in files and files[rel] != digest(path):
                fail(f"refusing to re-hash a frozen file: {rel}")
            files[rel] = digest(path)
    MANIFEST.write_text(json.dumps({"introduced_after": manifest["introduced_after"], "dirs": sorted(dirs),
                                    "files": dict(sorted(files.items()))}, indent=1) + "\n")
    print(f"manifest now lists {len(files)} files in {len(dirs)} frozen directories")
    return 0


def check(base: str) -> int:
    manifest = load()
    files, dirs = manifest["files"], manifest["dirs"]
    problems = []
    for rel, want in files.items():
        path = ROOT / rel
        if through_symlink(rel):
            problems.append(f"SYMLINK   {rel}: reached through a symbolic link")
        elif not path.is_file():
            problems.append(f"missing   {rel}")
        elif digest(path) != want:
            problems.append(f"CHANGED   {rel}")
    for directory in dirs:
        if through_symlink(directory) or not (ROOT / directory).is_dir():
            problems.append(f"SYMLINK   {directory}/: frozen directory is missing or reached through a symbolic link")
            continue
        for rel in files_on_disk(directory):
            if rel not in files:
                problems.append(f"UNLISTED  {rel}: file in a frozen directory that the manifest does not list")
    before = base_manifest(base, manifest["introduced_after"])
    if before is None:
        delta = f"base {base} is the recorded trunk commit, which has no manifest: all {len(files)} entries are new"
    else:
        if before["introduced_after"] != manifest["introduced_after"]:
            problems.append(f"MANIFEST  introduced_after changed since {base}")
        changed = [rel for rel, want in before["files"].items() if rel in files and files[rel] != want]
        removed = [rel for rel in before["files"] if rel not in files]
        problems += [f"MANIFEST  {rel}: re-hashed since {base}" for rel in changed]
        problems += [f"MANIFEST  {rel}: entry dropped since {base}" for rel in removed]
        problems += [f"MANIFEST  {d}/: frozen directory dropped since {base}" for d in before["dirs"] if d not in dirs]
        added = len([rel for rel in files if rel not in before["files"]])
        delta = f"manifest against {base}: {added} added, {len(changed)} changed, {len(removed)} removed"
    for line in problems:
        print(line)
    print(delta)
    if problems:
        print(f"frozen check FAILED: {len(problems)} problems")
        return 1
    print(f"frozen check ok: {len(files)} files unchanged, {len(dirs)} frozen directories, base {base}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--base", default=None, metavar="REF")
    group.add_argument("--add", nargs="+", metavar="PATH")
    args = parser.parse_args()
    return add(args.add) if args.add else check("HEAD" if args.base is None else args.base)


if __name__ == "__main__":
    sys.exit(main())
