"""`check`: is this checkout ready to run the demo? Reads only; starts and installs nothing.

Ports are not checked: every listener binds 127.0.0.1 on a port the operating system picks.
"""
from __future__ import annotations

import importlib.metadata
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKER_DIR = ROOT / "agents" / "worker_ts"
MIN_PYTHON = (3, 13)
MIN_NODE = 24
INSTALL_PY = "uv sync --frozen"
INSTALL_NODE = "(cd agents/worker_ts && npm ci --ignore-scripts)"


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def check_python() -> tuple[list[str], list[str]]:
    ok, bad = [], []
    v = sys.version_info
    if (v.major, v.minor) >= MIN_PYTHON:
        ok.append(f"Python {v.major}.{v.minor}.{v.micro} (needs {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or later)")
    else:
        bad.append(f"Python {v.major}.{v.minor}.{v.micro} is too old: the project needs "
                   f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]} or later. Run this with .venv/bin/python after `{INSTALL_PY}`.")
    return ok, bad


def check_python_packages() -> tuple[list[str], list[str]]:
    """Every package in uv.lock that is installed must be at the locked version; the direct
    dependencies of pyproject.toml must be installed. A locked package that is absent and is
    not a direct dependency is not a problem by itself (some are for other platforms)."""
    ok, bad = [], []
    try:
        lock = tomllib.loads((ROOT / "uv.lock").read_text())
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    except (OSError, tomllib.TOMLDecodeError) as e:
        return ok, [f"uv.lock or pyproject.toml cannot be read: {e}"]
    me = _norm(project["project"]["name"])
    direct = {_norm(re.split(r"[\[=<>!~ ;]", d, maxsplit=1)[0]) for d in project["project"].get("dependencies", [])}
    locked = {_norm(p["name"]): p.get("version") for p in lock.get("package", []) if _norm(p["name"]) != me}
    matched, wrong, missing = 0, [], []
    for name, version in sorted(locked.items()):
        try:
            have = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            if name in direct:
                missing.append(name)
            continue
        if have == version:
            matched += 1
        else:
            wrong.append(f"{name} is {have}, uv.lock pins {version}")
    for name in sorted(direct - set(locked)):
        bad.append(f"{name} is a dependency in pyproject.toml but is not in uv.lock")
    for name in missing:
        bad.append(f"Python package {name}=={locked[name]} is not installed in this interpreter. "
                   f"Run `{INSTALL_PY}` and use .venv/bin/python.")
    for line in wrong:
        bad.append(f"Python package {line}. Run `{INSTALL_PY}`.")
    if not missing and not wrong:
        ok.append(f"{matched} Python packages installed at the versions pinned in uv.lock "
                  f"({len(direct)} direct dependencies present)")
    return ok, bad


def check_node() -> tuple[list[str], list[str]]:
    ok, bad = [], []
    node = shutil.which("node")
    if not node:
        return ok, [f"node is not on PATH: the worker agent needs Node {MIN_NODE} or later."]
    try:
        out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
        major = int(out.lstrip("v").split(".")[0])
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        return ok, [f"`node --version` could not be run or read: {type(e).__name__}"]
    if major >= MIN_NODE:
        ok.append(f"Node {out} (needs {MIN_NODE} or later)")
    else:
        bad.append(f"Node {out} is too old: the worker agent needs Node {MIN_NODE} or later "
                   f"(it runs TypeScript source directly).")
    return ok, bad


def check_node_modules() -> tuple[list[str], list[str]]:
    ok, bad = [], []
    modules = WORKER_DIR / "node_modules"
    if not modules.is_dir():
        return ok, [f"agents/worker_ts/node_modules is missing. Run `{INSTALL_NODE}`."]
    try:
        wanted = json.loads((WORKER_DIR / "package.json").read_text()).get("dependencies", {})
    except (OSError, ValueError) as e:
        return ok, [f"agents/worker_ts/package.json cannot be read: {e}"]
    good = 0
    for name, version in sorted(wanted.items()):
        try:
            have = json.loads((modules / name / "package.json").read_text()).get("version")
        except (OSError, ValueError):
            bad.append(f"Node package {name} is not in agents/worker_ts/node_modules. Run `{INSTALL_NODE}`.")
            continue
        if have == version:
            good += 1
        else:
            bad.append(f"Node package {name} is {have}, package.json pins {version}. Run `{INSTALL_NODE}`.")
    if good == len(wanted):
        ok.append(f"agents/worker_ts/node_modules present, {good} direct dependencies at the pinned versions")
    return ok, bad


def run() -> tuple[list[str], list[str]]:
    ok: list[str] = []
    bad: list[str] = []
    for fn in (check_python, check_python_packages, check_node, check_node_modules):
        a, b = fn()
        ok += a
        bad += b
    return ok, bad
