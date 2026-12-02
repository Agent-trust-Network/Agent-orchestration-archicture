---
name: evidence-check
description: Check that every claim in a report, ticket or pull request is backed by something that was actually run or read. Use before posting a completion report or founder memo.
---
1. List each factual claim. Label it tested (you ran it at a named commit), documented (a committed file says so),
   inferred, unverified, or blocked.
2. For each tested claim, show the command, exit code, counts and commit. If you cannot, relabel it.
3. For each number, find its source line. Remove numbers you cannot source.
4. Search the text for: "verified", "passes", "secure", "production-ready", "approved", "independent", "human".
   Each must be literally true as written. Model reviewers are not people; typed names are not authentication.
5. List what was not run and what was not read.
6. Check that failures and failed predictions are present, not summarised away.
