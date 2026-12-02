---
paths:
  - "contracts/**"
  - "contracts_ea/**"
---
# Contracts

- The schema and the Python types must agree; the agreement tests prove it. Change both in one commit.
- Additive changes bump the minor version. A changed meaning of an existing field or enum value is a major version and needs an ADR.
- Every vocabulary in `aa_contracts/enums.py` is closed. Criterion status: `verified`, `contradicted`, `stale_inapplicable`, `not_establishable`. No overall field.
- Unknown major version: refuse. Never best-effort parse.
- Every new field needs a positive fixture and a negative fixture.
