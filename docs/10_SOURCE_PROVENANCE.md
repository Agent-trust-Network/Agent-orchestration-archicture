# 10. Source provenance

How this package was made, where each part came from, and what was left out and why.

## Method

The package was assembled from an **explicit allowlist** into an empty directory, and committed with a **new git
history**. No internal commit, branch or `.git` directory was copied. Files were extracted with `git archive` from
two named internal commits, so each file under `src/` and `engineering/foundation-branch/` is byte-identical to the
file at that commit (apart from the two directory renames noted below). The documents at the top level and under
`docs/`, `architecture/`, `examples/`, `scripts/` and `reviews/` were written for this package on 2026-12-02 (UTC).

The allowlist and the per-file sha256 values are in [`../REVIEW_PACKAGE_MANIFEST.md`](../REVIEW_PACKAGE_MANIFEST.md).

## Sources

| Part of this package | Internal source | Commit |
|---|---|---|
| `src/` | The trunk of the internal Agent Assurance repository (the commit the internal records call `main`) | `342ed83f1ec84d25f3da15e4527936163763f834`, 2026-11-17 |
| `engineering/foundation-branch/` | The engineering-foundation branch: **unmerged**, approved by the founder for continued engineering and not for merging | `27d98893ab98a8c22415a04192277d4c7a019f64`, 2026-12-02 |
| `docs/`, `architecture/`, `README.md`, `LICENSE_AND_USE.md` | Written for this package from the internal records at `27d9889` (state inventory, risk register, decisions list, roadmap, backlog, verification record) and from the runs described in `05` | n/a |
| `examples/reports/` | Output of the demo, run from this package | n/a |
| `scripts/` | Written for this package; they call the snapshot's own commands | n/a |

Renames inside `engineering/foundation-branch/`: `.claude/` is stored as `claude-config/` and `.github/` as
`github-proposed/`, so that neither is active configuration in this repository (the CI workflow in particular must
not run here). File contents are unchanged.

## What is included from the trunk

`pyproject.toml`, `uv.lock`, `.python-version`, `README.md`; all of `contracts/`, `services/`, `policy/`, `agents/`,
`verifier/`, `cli/`; `harness/integration/`; the scripts, expectations, pre-registrations and result documents of
`harness/e2e/` and `harness/adversarial/`; `docs/architecture/`, `docs/demo/`, `docs/integration/`; the five M1 review
files and their scripts under `docs/review/`; `backlog/` (the M1 ticket history).

## What was left out, and why

| Left out | Why |
|---|---|
| Kept first-run output directories of the two harness packs (`harness/e2e/first-run/`, `first-run-v2/`, `harness/adversarial/first-run/`; about 1,070 files) | Bulk run output that embeds a local machine path and user name. They are frozen evidence internally and are not edited, so they are omitted whole. The pre-registrations, expectations and result summaries are included. Consequence: `harness/e2e/score_v2.py` and comparisons against the first runs cannot be repeated from this package |
| Eleven kept "first failing run" text files beside the tests, and two review script outputs (`docs/review/scripts-04/output/r4_e_quarantine.txt`, `docs/review/scripts-02/output/r2_f_harness.out.txt`) | Same reason: tracebacks containing a local path. Their names are listed in the manifest. Consequence: the evidence that each fix's tests failed first is not visible here |
| `docs/research/`, `docs/founder/`, `docs/audit/` | Market and competitor research, a founder decision brief and the M1 engineering milestone report, and an audit of earlier lab work. Mostly business material; the milestone report's engineering content is covered by `src/backlog/README.md` and the harness result files |
| The trunk's `.claude/agents/` (seven role files) and `.gitignore` | Superseded by the foundation branch's role files, which are included; the package has its own `.gitignore` |
| `docs/security/` | A security re-review of an earlier, retired prototype, with proof-of-concept files containing fake credentials for redaction tests |
| `spikes/` | Throwaway compatibility spikes; their conclusions are in `src/docs/integration/AA-004-compatibility.md` |
| `docs/review/challenge-01-initial-recommendation.md` | A review of a business recommendation, not of code |
| Internal state inventory, risk register, decisions list, roadmap, feature register, product backlog, publication plan (foundation branch) | They mix engineering facts with founder decisions in progress and business material. Their engineering content is summarized in `03`, `05`, `06` and `07` with ticket identifiers. The invariants file is summarized in `04` |
| From the foundation branch's otherwise included directories: two path-rule files (`.claude/rules/research.md`, `frozen-evidence.md`), the frozen-evidence manifest data file (`tools/quality/frozen-manifest.json`), ticket `RC-15`, the verification record (`docs/engineering/VERIFY.md`) and the foundation version of the decision records (`docs/architecture/adr.md`, which adds proposed ADR-011 to ADR-015) | They list or describe internal files and lines of work that are not in this package. The checker script that reads the manifest is included; the verification record's results are in `05` and the proposed decision records are summarized in `04` section 5 |
| Reviews of the quality gates (three rounds) and of two branch fixes | Same reason; their findings are summarized in `04` and `05` |
| Control plane (`cp/m1-integrity`) | Unmerged, with an open finding and a pending merge decision |
| External-agent line (`ea/*`, `rc/*`) | Unmerged, with two open P0 defects, one of them a credential-handling defect in its own code |
| The two research lines | Research code, not reviewed for product use; the internal recommendation is to re-implement behind tickets. Their branch names and ticket identifiers are not used in this package |
| Interface (Design Lab) | A separate repository on synthetic data |
| Closed or parked studies (a separate lab initiative, a coordination benchmark, a vendor evaluation) and an earlier retired prototype | Not on the product path |
| All internal git history | The internal commits carry a personal e-mail address as author and include the excluded files |

If you need any of the engineering lines above to form a view, say so in the due diligence guide (question 10). The
founder decides what else can be shared.

## What "reproduced" means in this package

A result marked "run here" was produced on 2026-12-02 from a fresh copy of this package's files, in a Linux
container, by the AI session that assembled the package. It was not run by a person and not on a second machine. A
result marked "internal record" is quoted from the internal verification record at the commit named and was not
re-run.

## Reviews of this package

`reviews/REVIEW_RECORD.md` records a technical review and a security review of the first publication candidate, each
by a separate AI session that did not assemble it, what was done about each finding, and a re-check of the corrected
candidate by a third session. The full review texts are held by the founder (they quote internal records that are not in this
package). They are model reviews. They are not a human security certification. The check of the published commit
against the manifest is done at push time and reported to the founder; it cannot be recorded inside the commit it checks.
