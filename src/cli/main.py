"""Argument parsing and the four subcommands. See `python -m cli --help`."""
from __future__ import annotations

import argparse
import contextlib
import io
import pathlib
import sys
import textwrap

from . import envcheck, scenarios

ROOT = pathlib.Path(__file__).resolve().parents[1]

EXIT_NOTE = ("Exit codes: 0 means the command ran, whatever the report says. Exit codes never encode "
             "a verdict. 1: `check` found a problem. 2: the command could not run (bad arguments, a "
             "run directory that cannot be read, or the stack failed to start).")

DESCRIPTION = f"""\
Agent Assurance: run the local prototype end to end and read the result.

  demo    run one scenario on the real components and walk through it
  tour    four scenarios in sequence, with what to watch for in each
  report  show the stored report and evidence index of an earlier run
  check   is this checkout ready to run?

Everything runs on 127.0.0.1 with ports picked by the operating system.
The agents are scripted; the ERP and the authorization server are
simulators. Not a product and not security-certified.

{textwrap.fill(EXIT_NOTE, 72)}
"""

NOT_SHOWN = (
    ("From every report's limits (verifier)", (
        "A result means the record shows the stated criterion; it is not proof that the work is correct.",
        "The report assumes an honest authorization server, enforcement point, system of record and "
        "verifier. A compromised one of these, or an enforcement point that does not log, is not detected.",
        "Only the sources and the enforcement point named in the report are covered. A write path "
        "that does not run the same checks is outside what is claimed.",
        "A system of record that leaves records out is noticed only if the decision log names the record.",
    )),
    ("From the architecture baseline, section 9, and the reviews", (
        "The agents are scripted. No LLM decides anything here.",
        "The ERP and the authorization server are simulators written for this project.",
        "One trust domain on one machine. No federation between organisations.",
        "Not security-certified. Independent review found defects; fixes were made and re-run, "
        "some findings are still open and more review is pending (docs/review/, backlog/README.md).",
        "The protocol conclusion rests on what the verifier read from the worker with its own read-only "
        "credential and on the enforcement point's record of each MCP request. The worker's task, state "
        "history and claim are still the worker's own account: conformance is checked, not truthfulness.",
    )),
)


def _runner():
    """The end-to-end runner, imported, never copied (harness/e2e/run_e2e.py)."""
    e2e = str(ROOT / "harness" / "e2e")
    if e2e not in sys.path:
        sys.path.insert(0, e2e)
    import run_e2e
    return run_e2e


def run_scenario(sid: str, runs_dir: pathlib.Path | None) -> pathlib.Path:
    """Run one scenario through the runner's own `run_set` and return its directory. The
    runner's progress line (which compares with the pre-registered expectations of the test
    harness) is not shown: a demo reports what happened, not whether a test passed."""
    run_e2e = _runner()
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        run_dir, _ = run_e2e.run_set([sid], runs_dir)
    return run_dir / sid


def _emit(text: str) -> None:
    sys.stdout.write(text)
    sys.stdout.flush()


def _demo_one(name: str, runs_dir: pathlib.Path | None, color: bool) -> int:
    from . import walkthrough
    try:
        scn_dir = run_scenario(scenarios.scenario_id(name), runs_dir)
        _emit(walkthrough.render_demo(scn_dir, color=color))
    except walkthrough.StoredRunError as e:
        print(f"The scenario did not produce a report: {e}", file=sys.stderr)
        print("Run `.venv/bin/python -m cli check` to look for a setup problem.", file=sys.stderr)
        return 2
    return 0


def cmd_demo(a: argparse.Namespace) -> int:
    if a.list:
        width = max(map(len, scenarios.FRIENDLY))
        for name, entry in scenarios.FRIENDLY.items():
            print(f"{name:<{width}}  {entry['id']:<3}  {entry['what']}")
        return 0
    if a.name and a.scenario and a.name != a.scenario:
        print(f"two different scenarios were named: {a.name} and {a.scenario}", file=sys.stderr)
        return 2
    return _demo_one(a.scenario or a.name or scenarios.DEFAULT, a.runs_dir, a.color)


def cmd_tour(a: argparse.Namespace) -> int:
    total = len(scenarios.TOUR)
    for n, name in enumerate(scenarios.TOUR, 1):
        watch = scenarios.FRIENDLY[name]["watch"]
        _emit(f"\n### Tour {n} of {total}: {name}\n### {watch[0]}\n### {watch[1]}\n\n")
        code = _demo_one(name, a.runs_dir, a.color)
        if code:
            return code
    lines = ["", "=" * 72, "What this does not show", "=" * 72]
    for heading, items in NOT_SHOWN:
        lines += ["", heading + ":"]
        for item in items:
            lines += textwrap.wrap(item, 79, initial_indent="  - ", subsequent_indent="    ")
    lines += ["", "More scenarios: .venv/bin/python -m cli demo --list", ""]
    _emit("\n".join(lines))
    return 0


def cmd_report(a: argparse.Namespace) -> int:
    from . import walkthrough
    run_dir = a.run_dir
    if not run_dir.is_dir():
        print(f"{run_dir} is not a directory. Run directories are under runs/.", file=sys.stderr)
        return 2
    if a.scenario:
        sid = scenarios.scenario_id(a.scenario) if a.scenario in scenarios.FRIENDLY else a.scenario
        dirs = [run_dir / sid]
        if not dirs[0].is_dir():
            have = ", ".join(p.name for p in walkthrough.scenario_dirs(run_dir)) or "none"
            print(f"{run_dir} has no scenario {sid} (it has: {have}).", file=sys.stderr)
            return 2
    else:
        dirs = walkthrough.scenario_dirs(run_dir)
        if not dirs:
            print(f"{run_dir} holds no scenario directory with a report.", file=sys.stderr)
            return 2
    for d in dirs:
        try:
            _emit(walkthrough.render_stored(d, color=a.color))
        except walkthrough.StoredRunError as e:
            print(str(e), file=sys.stderr)
            return 2
    return 0


def cmd_check(a: argparse.Namespace) -> int:
    ok, bad = envcheck.run()
    for line in ok:
        print(f"ok       {line}")
    for line in bad:
        print(f"PROBLEM  {line}")
    print("ports    not checked: every listener uses 127.0.0.1 and a port picked by the operating system")
    if bad:
        print(f"{len(bad)} problem(s). Fix them, then run this again.")
        return 1
    print("Ready. Next: .venv/bin/python -m cli demo")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m cli", description=DESCRIPTION,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True, metavar="{demo,tour,report,check}")

    def common(sp, runs: bool):
        sp.add_argument("--color", action="store_true", help="bold section headings (default: no colour)")
        if runs:
            sp.add_argument("--runs-dir", type=pathlib.Path, metavar="DIR",
                            help="where the run record is written (default: runs/)")

    d = sub.add_parser("demo", help="run one scenario end to end and walk through it", epilog=EXIT_NOTE)
    d.add_argument("name", nargs="?", choices=list(scenarios.FRIENDLY), metavar="NAME",
                   help="same as --scenario NAME")
    d.add_argument("--scenario", choices=list(scenarios.FRIENDLY), metavar="NAME",
                   help=f"one of the names shown by --list (default: {scenarios.DEFAULT})")
    d.add_argument("--list", action="store_true", help="list the scenarios, one line each, and exit")
    common(d, True)
    d.set_defaults(fn=cmd_demo)

    t = sub.add_parser("tour", help="four scenarios in sequence: " + ", ".join(scenarios.TOUR), epilog=EXIT_NOTE)
    common(t, True)
    t.set_defaults(fn=cmd_tour)

    r = sub.add_parser("report", help="show the stored report and evidence index of an earlier run",
                       epilog=EXIT_NOTE)
    r.add_argument("run_dir", type=pathlib.Path, metavar="RUN_DIR",
                   help="a directory under runs/, or one scenario directory inside it")
    r.add_argument("scenario", nargs="?", metavar="SCENARIO",
                   help="a scenario name or id (S1, honest, ...); default: every scenario in RUN_DIR")
    common(r, False)
    r.set_defaults(fn=cmd_report)

    c = sub.add_parser("check", help="environment self-check; exit 1 if anything is wrong", epilog=EXIT_NOTE)
    c.set_defaults(fn=cmd_check)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)
