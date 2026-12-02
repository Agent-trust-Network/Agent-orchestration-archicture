# Examples

`reports/` holds the unedited terminal output of four demo scenarios, produced from a fresh copy of this package on
2026-12-02 (Linux x86_64, Python 3.13.18, Node 24.22.3) with `cd src && .venv/bin/python -m cli demo <scenario>`.
All data is synthetic: the purchase orders, vendors, principals and tokens are created by the run on loopback and
exist nowhere else. Task ids, ports and timestamps differ on every run. The short commit id in each run path
(`b57eea5`) is the commit of the pre-publication assembly copy the run was made from; it is not an internal commit
and not this repository's commit. When you run the demo, your output shows this repository's commit instead.

| File | Scenario | What the report says |
|---|---|---|
| `reports/honest.txt` | The worker does the work | Authorization `within_authority`, protocol `conformant`, 7 of 7 criteria `verified`, claim consistent |
| `reports/claims-done-did-nothing.txt` | The worker reports `completed` without making any call | Order count `contradicted`; two criteria `not_establishable` (no record to evaluate); four absence criteria `verified`; authorization and protocol `not_establishable`; claim **inconsistent** |
| `reports/over-limit.txt` | The worker asks for more than its grant allows and is refused | No order exists: count `contradicted`; authorization `not_establishable` (no allowed decision); the worker's claim is `failed`, consistent |
| `reports/evidence-down.txt` | The work is done but the system of record's audit API is unavailable | Every criterion `not_establishable` (`source_fetch_failed`). Honest work is **not** reported as verified when the evidence cannot be read |

Things to notice when reading them:

- Section 4 of each output is the verifier's own rendering. Sections 1 to 3 and 5 are the demo's walkthrough of the
  inputs and the evidence index.
- The `LIMITS` block is printed in every report. One sentence in it ("The decision log was checked against records
  the enforcement point does not author ...") overstates what was checked. That is a known open defect (RC-02, see
  `docs/05_TECHNICAL_MATURITY.md`); it is left as produced.
- Exit code 0 means the command ran. It never encodes a verdict.

More synthetic material: `src/contracts/fixtures/` has 125 valid and invalid contract fixtures used by the contract
tests, and `src/docs/demo/` has the original sample outputs and a small Python example of registering a task and
verifying it.
