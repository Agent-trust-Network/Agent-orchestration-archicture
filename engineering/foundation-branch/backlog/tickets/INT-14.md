# INT-14 Publish run-file envelope schemas in the contract package

| Field | Value |
|---|---|
| Type | Feature |
| Priority | P0 for any live data in the interface |
| Status | Ready once step 0 is done: copy the proposed schema and a sample of the run-file corpus from the Design Lab repository (a separate repository, bundle only) into the ticket branch. Merge waits for AR-1 |
| Security-sensitive | Yes (public contract; unknown-version behaviour) |
| Expectations author | sdet (unknown-version and malformed-envelope cases) |
| Implementer | platform-engineer |
| Independent reviewer | independent-reviewer for semantics; ux-reviewer checks the schema against the Design Lab's documented reader (it cannot run the Design Lab from this repository) |
| Branch from / worktree | `cp/m1-integrity` 16b6918, branch `cp/int-14-run-file-schemas` |
| Permitted paths | `contracts/` |
| Depends on | AR-1 for merge. No dependency to start |
| Complexity | Medium |

**First executable step (step 0).** Import, byte for byte, from the Design Lab repository at 3a18e6a (bundle
`design-lab.bundle`, sha256 in the project library's `DESIGN-LAB-TRANSFER.md`): `contracts/proposed/run-files.v1.schema.json`
and `fixtures/v2-real/` (39 run folders with `manifest.json`, which records for each file its source path in this
repository at 16b6918 and its sha256 before and after sanitising). Record the schema's sha256 in the commit. The schema
is not retyped or "improved" in this step; any change to it is a later, reviewed step. Amendment from the Design Lab
closure: `backlog/tickets/INT-14-amendment.md`.

**User and job.** Anyone building a consumer of run records (the interface, an exporter, an external verifier) from
the contract package alone.

**Problem and evidence.** Design Lab finding F5 (`docs/contracts/09-int-13-real-run-findings.md` in the Design Lab
repository): the contract package validates records but not the files that hold them. Real run files are envelopes
with `complete`, `as_of` and `error`; a consumer built from the package read them wrongly. Adversarial runs have no
`observations.json`. Checked 2026-12-02: `contracts/` on every branch holds one schema and no run-file schema.

**Current code status.** Not started in this repository. A proposed schema exists in the Design Lab repository
(`contracts/proposed/run-files.v1.schema.json`) and is reported to validate 452 real run files [documented, not
re-run here].

**Goal.** One versioned schema per run file, a validator test over real run files from the kept evaluations, and a
written rule for unknown major versions: refuse. **Non-goals.** The JSON API (INT-01). Any change to what the control
plane writes.

**Affected contracts and consumers.** New files under `contracts/`; additive. Consumers: Design Lab
`ControlPlaneHttpStore`, evidence-integrity manifest.

**Trust boundary.** None moved. The schema must carry `complete: false` and `error` through; a consumer may not treat
an incomplete file as a complete one (invariant 3).

**Acceptance criteria**
- Given every run file under the kept control-plane evaluations at 16b6918 (the implementer lists the directories in
  the ticket before starting; none is named here because they were not enumerated in this pass), when validated, then 0 are invalid.
- Given a file with `complete: false`, a missing `observations.json`, a truncated file, and an unknown major version,
  then each has a defined result and none validates as a complete record.
- Given the Design Lab's 452-file corpus, the schema here and the proposed one agree, or each difference is listed.
- The contract package states its version and the schema's sha256 (prepares INT-02).

**Negative and adversarial tests.** Fixtures for each case above, written first. Include an envelope that is valid
JSON but claims `complete: true` with an `error` set.

**Verification commands.** `python -m unittest discover -s contracts/tests -t .`.

**Rollout and rollback.** Additive files; delete to roll back.

**Out of scope.** INT-01 to INT-03, INT-15, INT-16.

**Evidence of completion.** _None yet._
