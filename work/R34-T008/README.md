# Check results for R34-T008

Notes and outputs for [Issue #8](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/8) (`4.4 End of module quiz.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T008` from commit `226eece23cc6f8a54927af43ce23c97195bf0bdb`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the failure-and-recovery output is in [`actual_example_output.json`](./actual_example_output.json).

| Scenario ID | Case | Expected | Actual | `recovered_after_failure` | Match |
| --- | --- | --- | --- | --- | --- |
| `m4-siem-missing-asset` | Failure (documented missing `asset`) | `FAIL` | `FAIL` | `false` | Yes |
| `m4-soc-recovery-complete` | Recovery (next valid SOC/SIEM scenario) | `PASS` | `PASS` | `true` | Yes |
| `m4-xdr-unrelated-control` | Boundary (unrelated printer control) | `FLAG_FOR_REVIEW` | `FLAG_FOR_REVIEW` | `false` | Yes |

## Runs checked

- `python3 ./applied-labs/r34-t008/example.py --require-recovery` (saved in [`actual_example_output.json`](./actual_example_output.json)): evaluated 3 scenarios (`passed: 1`, `flagged_for_review: 1`, `failed: 1`, `failure_then_recovery_verified: true`), `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t008 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 12 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t008/example.py --require-pass` exited with `EXIT_CODE=1` on the mixed 3-scenario fixture.
  - A deliberate wrong assertion (`assertEqual(res.status, example.STATUS_PASS)` when `asset` is empty) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
