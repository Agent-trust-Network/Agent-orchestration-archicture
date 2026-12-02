---
name: contract-check
description: Check a change to schemas, typed records, report fields or reason codes for compatibility and consumers. Use on any diff under contracts/, contracts_ea/ or report-producing code.
---
1. `git diff <base> -- contracts contracts_ea` and list every added, removed or re-meant field and enum value.
2. Classify: additive (minor), changed meaning or removal (major, needs an ADR).
3. Run `python -m unittest discover -s contracts/tests -t .`; on `ea/*` also
   `python contracts_ea/design-lab-ui-v1/validate_examples.py`. Paste the counts.
4. For each changed field, find its readers: `git grep -n "<field>"` in `verifier/`, `control_plane/`,
   `external_assurance/`, `research/evidence_integrity/`, and the Design Lab contract documents.
5. Confirm a positive and a negative fixture exist for each new field, and that an unknown major version is refused.
6. Confirm no field merges conclusions or adds a score.
7. Report: change list, class, test output, consumers and whether each was told, open questions.
