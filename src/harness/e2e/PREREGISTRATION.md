# Pre-registration of the first end-to-end scenario set (AA-018)

| Item | Value |
|---|---|
| File | `harness/e2e/expectations.json` |
| sha256 | `c57112a92d519dfe000127f016bfa4094067e3c125151b965d91a70fdc081f56` |
| Written and hashed (UTC) | 2026-11-17T02:24:04Z |
| Repository commit | `b63730f` |

Written from `docs/architecture/00-architecture-baseline.md`, `docs/architecture/01-interfaces.md`, the component
READMEs and a reading of the component sources. **No component, no scenario and no part of the harness had been
executed when the file was hashed**; the runner did not exist yet. Harness debugging happened after the hash.

Rules kept afterwards:

- `expectations.json` is never edited. `run_e2e.py` recomputes the sha256 on every run and refuses to score if it
  differs from the value above.
- An expectation believed to be wrong stays as written and is recorded in `FINDINGS.md` as an expectation error.
- The output of the first complete scored run is kept unmodified in `harness/e2e/first-run/`.
- S13 is pre-registered as an expected miss: the prediction is a false `contradicted`, not a false `verified`.
