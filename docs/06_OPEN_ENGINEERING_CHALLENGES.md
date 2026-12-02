# 6. Open engineering challenges

The problems that are actually hard, in the order the project ranks them: first anything that makes a report say more
than the evidence supports, then anything that blocks other work, then the first usable slice, then breadth. Ticket
identifiers are the internal ones.

## 1. What can an authorization conclusion honestly rest on?

**Today.** `within_authority` is derived from the enforcement point's decision log and the grants. The verifier
re-evaluates each allow against the grant and cross-checks counts and times against the authorization server. That
catches an agent acting outside its grant through the enforcement point (all 12 should-catch cases in the adversarial
pack). It does not catch an enforcement point that misbehaves and keeps its log consistent, or a change made directly
in the database.

**Why it is hard.** Any evidence of "this call was allowed" is written by some party. If that party is the one doing
the enforcing, the evidence is a self-description. Moving it elsewhere needs a second principal that sees every call:
per-call receipts signed by the authorization server and checked by the system of record is the proposal (RC-13,
not started). That changes what a customer has to deploy.

**Open questions.** Is a clearly worded reliance statement enough for a first version? (Proposed ADR-014 says every
`within_authority` must state what it rests on.) Which real systems could carry a receipt? What does the report say
when only the enforcement point's word is available?

Tickets: RC-01, RC-02, RC-06, RC-07, RC-13, RC-15.

## 2. Task attribution when a credential is shared

**Today.** On the baseline, the enforcement point stamps each record with the grant, so a record belongs to a task by
construction. Real systems (a Git host, a CRM) offer an account and a timestamp. With one account doing two tasks, a
later write makes the earlier task look like it acted outside its authority, and the obvious repair (assign by time
window) lets a credential holder move a write into another task.

**Why it is hard.** It is partly not a software problem. If the system of record cannot bind a write to a task, no
verifier logic can recover the binding; the honest answer may be `not_establishable`, or a deployment requirement
(one credential per run). The founder decision that blocks the ticket is exactly that: may a report say
`outside_authority` for an account that is not provably bound to one task?

Tickets: EA-T26 (P0, no code on any branch); per-run credentials as a lab test is a research-line ticket.

## 3. Knowing that a read was complete

A verifier that reads half the records and reports on them is worse than no verifier. The baseline treats truncation
as `not_establishable` and bounds every read. On real APIs completeness is harder: pagination that clamps silently,
feeds that omit event types, deleted records. One external reader stops at the first short page; one criteria version
gave a false `verified` because the disqualifying action was on page 2.

A related problem on the chosen first use case: a Git host's check results are not independent evidence by default.
Check names are chosen by the workflow author, a cancelled or skipped job can look like a pass, CI may run under a
shared identity, a status can be written by the party being checked, and approvals can be weak. An earlier internal
prototype produced false passes this way on real records, in one case with no attacker involved.

Tickets: EA-T33, EA-T34, EA-T24, EA-T31, RC-17, VER-01, CP-T29.

## 4. One trunk

Five lines of work have not merged since 2026-11-17. The internal roadmap fixes an order (governance files; the two
red tests; the report-wording and authorization fixes as verifier-only changes; the control plane; then the
external-agent line once its two P0 defects are fixed). Each step needs a review of the exact commit and a founder
decision. The lines merge without textual conflict; whether they work together is untested.

Tickets: ENG-01, ENG-02, ENG-06, CP-T42, CP-T34, VER-01.

## 5. Gates that are actually controls

A quality gate that a change can edit and then pass is not a control. Three review rounds have shown the current
gates can be made to print a full pass on a red commit. The structural part of the answer is outside the code:
protected branches, a required check that runs somewhere the change cannot touch, and a person reading diffs of the
gate files.

Tickets: ENG-03, ENG-07.

## 6. Isolation of untrusted code

Verifying an agent means running, or sitting next to, code and output the project does not trust. Agent runs are not
confined at the OS level, and in the demo the verifier shares a process with the coordinator. One research lab let
the code under test influence its own oracle. Per-run credentials,
environment allow-lists and OS confinement are specified, not built.

Tickets: CP-T41, CP-SCRUB, and research-line tickets.

## 7. Evidence integrity without overclaiming

Signing a report proves who issued it and that it was not altered. It does not make it true, and a signed wrong
report is more persuasive than an unsigned one. The research prototype works in a lab. What is missing is the hard
part: who holds the keys, who holds the state a relying party checks against, how revocation and rollback work, and
binding authorization evidence under a principal other than the enforcement point.

Tickets: RC-18, and research-line tickets; whether this leaves research is a founder decision.

## 8. A release gate that binds

The control plane can compute "ready". Nothing stops a pipeline from ignoring it. A decision that binds has to be
enforced by the Git host's own required check or hook, for one exact commit, without the control plane holding admin
credentials. The gate also has an open defect where a finished-but-wrong run passes under a new workflow version.

Tickets: CP-T34, CP-T02, and two binding-gate tickets.

## 9. From simulator to a system the project does not operate

Everything on the baseline runs against simulators the project wrote. The claims transfer to a real system only as
far as that system offers an independent read path, a way to bind writes to tasks, and complete reads. Connecting to
one system the project does not operate, and one agent it did not commission, both need founder approval and are not
started.

Tickets: CP-T29, CP-T37, LAB-01.

## 10. A read path for people

No API. The interface runs on synthetic and imported data, and has two defects that matter for this product in
particular: values that are not `verified` get a success mark, and a broken integrity chain does not withdraw the
conclusions from the screen. No person outside the project has used it. Whether three separate conclusions without a
summary help someone decide is an open empirical question.

Tickets: INT-01 to INT-03, INT-14, UI-01, UI-02.

## 11. Is there a user?

Not an engineering problem, but it decides which of the above matter. No validation exists, and one internal study
points the other way for the simplest use case. An engineering partner should expect the first usable slice to be
partly an experiment to find out.
