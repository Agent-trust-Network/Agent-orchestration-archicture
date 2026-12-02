#!/usr/bin/env bash
# Runs the suites of the snapshot that finish in about 80 seconds in total.
# It is a partial check. The three slow suites (verifier, enforcement point, coordinator) are
# listed in docs/05_TECHNICAL_MATURITY.md with their commands and recorded results.
# The adversarial pack exits 1 by design (it reports the documented false acceptances), so its
# exit code is printed, not used.
set -uo pipefail
cd "$(dirname "$0")/../src"
PY=.venv/bin/python
fail=0
run() { echo; echo "== $1"; shift; "$@"; local rc=$?; echo "-- exit $rc"; [ $rc -eq 0 ] || fail=1; }
run "contracts"                 $PY -m unittest discover -s contracts/tests -t .
run "authorization server"      $PY -m unittest discover -s services/authz/tests -t .
run "system of record"          $PY -m unittest discover -s services/sor_erp/tests -t .
run "CLI"                       $PY -m unittest discover -s cli/tests -t .
run "worker (TypeScript)"       bash -c 'cd agents/worker_ts && node --test test/*.test.ts'
run "smoke"                     $PY harness/integration/smoke_erp_verifier.py
run "end to end"                $PY -m unittest harness/e2e/tests/test_e2e.py
out=$(mktemp -d)
echo; echo "== adversarial pack (exit 1 is the recorded state; see src/harness/adversarial/RESULTS.md)"
$PY harness/adversarial/run_adversarial.py --out "$out/adversarial"; echo "-- exit $? (not counted); results in $out/adversarial"
echo
if [ $fail -eq 0 ]; then echo "PARTIAL CHECK: every fast suite exited 0"; else echo "PARTIAL CHECK: at least one fast suite failed (the system-of-record suite has a known failure that depends on the kernel listen queue, ENG-01)"; fi
exit $fail
