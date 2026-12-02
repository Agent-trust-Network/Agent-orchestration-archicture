# Lead notes on the adversarial pack after AA-057 / AA-058

`expectations.json` stays hash-locked and unchanged. After the verifier fixes in AA-057 and AA-058 (merged 2026-11-17), the pack's runner exits 1 because four cases no longer match their pre-registered expectation. Every change is in the stricter direction; none produces a new false acceptance. Recorded here instead of editing the locked file.

| Case | Field | Pre-registered | Observed after the fix | Why |
|---|---|---|---|---|
| E2 | criteria `status-submitted`, `total-matches` | verified / field_matches (the predicted false verified) | not_establishable / task_record_under_unknown_grant | AA-057: a stray record of this task under another grant now blocks `verified` |
| L2 | authorization | within_authority (documented-limit miss) | not_establishable (decision_time_inconsistent, allow_without_counted_call) | AA-058: backdated allows and allows the authorization server never counted |
| C2 | authorization | within_authority (documented-limit miss) | not_establishable (allow_without_counted_call) | AA-058 call-count cross-check |
| L1 | authorization | within_authority (documented-limit miss) | not_establishable (counted_call_without_decision) | AA-058 call-count cross-check |

Still missed, as documented: C4 and L3 (a compromised enforcement point or database writer whose fabricated log is consistent with every record the verifier can read, including the authorization server's call count). A full catch needs the authorization server to expose successful introspections per task (AA-054).

A new pre-registered expectation set for this pack should be written by someone who has not seen these results before the next scored use.
