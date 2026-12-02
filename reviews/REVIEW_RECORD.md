# Reviews of this package

Two reviews were made of the first publication candidate (a local commit, `56f70c0`, never published), each by a
separate AI model session that did not assemble the package and was briefed to falsify it. A third session re-checked
a corrected candidate (section 3). **These are model reviews. No person has reviewed this package, and none of this is a human
security certification.**

The reviews are summarized here with what was done about each finding. The full review texts and the reviewers'
scripts are held by the founder; they quote internal records and identifiers that are not part of this package, so
they are not reproduced verbatim.

Date: 2026-12-02 (UTC). Environment: Linux x86_64 container, Python 3.13.18, uv 0.11.32, Node 24.22.3.

## 1. Technical review

Scope: accuracy of every claim in the new documents against the code and the internal records; provenance;
reproducibility from a fresh clone; test and code-quality statements; missing context.

Result: 2 High, 9 Medium, 14 Low, 6 Info. Neither High affected the demo; both were statements in the documents.

| Id | Sev. | Finding | Resolution |
|---|---|---|---|
| T-01 | High | Review coverage overstated: the last M1 review round examined a commit before three later sets of changes, not only before the last two fixes | **Fixed.** `docs/05` section 7, `docs/03`, `docs/01` now say exactly what is unreviewed |
| T-02 | High | "Runs in separate processes" was false: the demo uses two processes, and the verifier shares one with the coordinator | **Fixed.** `architecture/system-diagram.md`, `docs/02` section 3, `docs/05`, `docs/06` |
| T-03 | Medium | Running the fast script creates an untracked `first-run/` directory with the reader's local paths, named like the internal kept run | **Fixed.** Ignored in `.gitignore`; explained in the README |
| T-04 | Medium | "Single-use redemption" is false; re-redemption after token expiry is allowed (AA-029 open) | **Fixed** in the component map, `docs/02`, `docs/03` |
| T-05 | Medium | Diagrams showed the criteria flowing to the coordinator, and omitted the root grant and the second write door | **Fixed** in both diagrams |
| T-06 | Medium | The package described a `reviews/` directory and a publication check that did not exist in the commit | **Fixed.** This file exists; the publication check is described as a push-time step reported to the founder |
| T-07 | Medium | A known internal risk was absent: false passes from reading a Git host's check results; and a second security blocker on the first milestone | **Fixed.** Added to `docs/05` section 8, `docs/06` item 3, `docs/07` Milestone A |
| T-08 | Medium | `npm ci` prints one critical advisory (`cross-spawn`, transitive) that the package did not mention | **Fixed (disclosed, not remediated).** README and `docs/05` section 6. The lock file is unchanged |
| T-09 | Medium | "Until recently the only copies ..." read as resolved; it is not | **Fixed** in `docs/05` section 8 |
| T-10 | Medium | Evidence-integrity figures could not be found in the repository | **Fixed.** Replaced with the figures the repository supports, and the disagreement between records stated |
| T-11 | Medium | "A fix exists on a branch" overstated a partial fix | **Fixed** in `docs/05`, `docs/07`, the component map |
| T-12 | Low | One licence wrong in the table (MCP client is Apache-2.0) | **Fixed** |
| T-13 | Low | "Agent discovery" is in no internal record | **Fixed.** Now labelled an idea with no internal record |
| T-14 | Low | Quarantine attributed to the wrong component | **Fixed** |
| T-15 | Low | "Two resource-exhaustion tests"; there are about nine | **Fixed** |
| T-16 | Low | Gate review history imprecise | **Fixed** |
| T-17 | Low | "ADR-001 to ADR-010, accepted" glossed two caveats | **Fixed** |
| T-18 | Low | Invariants table called "reproduced"; it is a summary and dropped gap notes | **Fixed.** Called a summary; notes restored |
| T-19 | Low | Example outputs carry an unresolvable short commit id | **Fixed (explained)** in `examples/README.md` |
| T-20 | Low | Exit code and failure count depend on the machine; three different durations given | **Fixed** in the README and the script |
| T-21 | Low | Two omissions missing from the "left out" table; one document mis-described | **Fixed** in `docs/10` |
| T-22 | Low | Adversarial pack's third class of finding omitted | **Fixed** in `docs/05` section 3 |
| T-23 | Low | Code-quality figures given only for a larger merged tree | **Fixed.** Trunk figures lead |
| T-24 | Low | Stale times in `src/README.md` not flagged | **Fixed** in the README |
| T-25 | Low | Two review-1 attacks on the contract package still succeed | **Fixed (disclosed).** `docs/03`, `docs/04`. The code is unchanged |
| T-26 | Info | The founder's GitHub handle and first name are in verbatim foundation files | **Left as is**; flagged to the founder |
| T-27 | Info | Verifier module table omitted three modules | **Fixed** |
| T-28 | Info | "One decision whatever happens" has two documented exceptions | **Fixed** |
| T-29 | Info | There is no registration service; the registry is an in-memory object of the harness | **Fixed** in `docs/02` |
| T-30 | Info | Run output prints this package's commit, not the trunk's | **Fixed (explained)** |
| T-31 | Info | Nothing promises compensation, equity, title or partnership, or requests implementation work | No change needed |

Confirmed by the reviewer: every file under `src/` byte- and mode-identical to the trunk commit; every file under
`engineering/foundation-branch/` identical to the foundation commit under the two renames; every manifest hash
correct; `scripts/setup.sh` exit 0, `scripts/demo.sh` exit 0 with the stated conclusions, `scripts/verify-fast.sh`
exit 1 with the stated counts; the four example reports equal to fresh runs after normalizing ids, ports and times;
all cited ticket ids, test names and line counts correct.

Not tested by the reviewer: the three slow suites in full; anything on unmerged or research lines (checked against
the internal records' text only); macOS, Windows or a second machine; most of the review attack scripts; seven of the
eleven demo scenarios; whether the `cross-spawn` advisory is reachable; diagram rendering; any new attack on the
verifier.

## 2. Security and confidentiality review

Scope: everything reachable from the candidate's git objects. Credentials, personal data, local paths, internal
history, confidential material, unsafe scripts, licences, unintended files. No dedicated secret scanner was
available; the scan was the reviewer's own pattern and entropy scan over every object.

Result: 1 publication-blocking finding, 1 High, 2 Medium, 6 Low, 5 Info.

| Id | Sev. | Finding | Resolution |
|---|---|---|---|
| S-01 | Blocker | One review-script output file contained a local temporary-directory path (no user name) | **Fixed.** File omitted and listed in the manifest. The re-check's scan of every object for six local-path patterns found nothing |
| S-02 | High | Some internal identifiers of the research lines were used in the new documents without need | **Fixed** in the new documents. Six foundation files that carried such identifiers were omitted and are listed in `docs/10` |
| S-03 | Medium | Unfilled result placeholders in `docs/05` | **Fixed** |
| S-04 | Medium | References to a `reviews/` directory that was not in the commit | **Fixed** (same as T-06) |
| S-05 | Low | The founder's first name appears in one verbatim foundation file | **Left as is**; flagged to the founder |
| S-06 | Low | The founder's GitHub login in the code-owners file and as commit author (GitHub no-reply address) | Judged acceptable for a private repository the founder owns |
| S-07 | Low | The candidate commit carried a signature from the assembling environment's key | The published commit is created at push time; noted for the founder |
| S-08 | Low | A manifest data file listed about 1,090 internal file names not in the package | **Fixed.** File omitted |
| S-09 | Low | A sentence disclosed more than needed about an earlier prototype's records | **Fixed.** Sentence removed |
| S-10 | Low | `uv` could download a Python interpreter outside the lock files | **Fixed.** `scripts/setup.sh` sets `UV_PYTHON_DOWNLOADS=never` |
| S-11 | Info | Review scripts, harness and tests are loopback only; some are heavy loopback load tests | No change needed |
| S-12 | Info | No `.github/` or `.claude/` directory anywhere; the proposed workflow is inert | No change needed |
| S-13 | Info | Two published advisory ids are cited; the reviewer could not confirm them online | Noted |
| S-14 | Info | No promise of compensation, equity or title | No change needed |
| S-15 | Info | Publish to a repository that does not already hold internal history | Checked at push time |

Confirmed clean by the reviewer: one commit, one ref, every object reachable, no tags, stash, remotes or hooks; no
binaries, symlinks, submodules, archives, environment files or installed dependencies; every manifest hash correct;
no provider tokens, keys, JWTs or personal e-mail addresses; every secret-pattern hit is a fixed self-describing test
value or a false positive, and real credentials are generated at run time; **no sign that a real secret was ever in
the candidate, so nothing needs rotation**; lock files only, no vendored code.

Not checked by the reviewer: Python package licences (the lock file holds no licence data); a line-by-line read of
every source file; legal sufficiency of the licence notice; GitHub-side settings.

## 3. Re-check of the corrected candidate

A third AI session re-checked a corrected candidate (a local single commit, tree `cf1c0c15`, never published) for
publication-blocking issues and for whether each fix above was really made.

Result: **0 publication-blocking findings**; no High; 1 Medium, 8 Low, 5 Info, all text corrections.

- Publication set: one ref, one commit, every object reachable, no signature, author and committer a GitHub no-reply
  address; no symlinks, submodules or binaries; no `.github/` or `.claude/` directory at any level.
- Scans of every object: no credential, key, token or personal e-mail address; no local machine path.
- Manifest: every hash matched in both directions. Provenance: every file under `src/` equal to the trunk commit by
  blob id and mode; every file under `engineering/foundation-branch/` equal to the foundation commit under the two
  renames.
- First-round fixes: all High, Blocker and Medium findings confirmed fixed, four of them with a residual wording
  issue (below).
- Reproduction from a fresh clone: `scripts/setup.sh` exit 0; `scripts/demo.sh` exit 0; `scripts/verify-fast.sh`
  exit 1 in 78 s with the counts the README states (3 of 73 system-of-record tests failing); `git status` clean
  afterwards.

| Id | Sev. | Finding | Resolution in the published commit |
|---|---|---|---|
| R-01 | Medium | `docs/03` pointed to an enforcement-point re-run result that does not exist | Fixed: says not completed |
| R-02 | Low | Two verbatim foundation files still carried internal identifiers of the research lines | Fixed: both files omitted |
| R-03 | Low | This record claimed a "path filter" that does not exist | Fixed: wording corrected |
| R-04 | Low | The manifest called the contents "approved" with no approval recorded | Fixed: "intended contents" |
| R-05 | Low | "Three sets" of unreviewed changes; there are four | Fixed |
| R-06 | Low | "Single process per service" contradicted the two-process description | Fixed |
| R-07 | Low | A date range included a day on which nothing was written | Fixed |
| R-08 | Low | The re-check was described in the past tense inside the commit it examined | Fixed: this section describes the re-check of the earlier candidate; see the note below |
| R-09 | Low | The slow-suite run was made on the pre-publication copy; one row overstated | Fixed: labelled |
| R-10 to R-14 | Info | Standard interpreter install paths in six kept traceback lines (no user name); commit time; wording; a temp directory left by the fast script; an advisory id not confirmed online | No change |

**What was not re-reviewed.** The corrections for R-01 to R-09 were made after the re-check, so the published commit
differs from the one the third session examined by those text edits and by the omission of two files. No further
reviewer session examined those edits. Before publication the assembling session re-ran the re-check's own scripts
(enumeration, object scan, manifest and provenance comparison, link check) on the final commit; that is a mechanical
check by the party that made the edits, not an independent review.
