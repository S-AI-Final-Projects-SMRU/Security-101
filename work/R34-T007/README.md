# Check results for R34-T007

Notes and outputs for [Issue #7](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/7) (`1.2 Common cybersecurity threats.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T007` from commit `9b0ba9cdb7b7b41cdf1dc52090c17f6416b494da`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the worked-example regression output is in [`actual_example_output.json`](./actual_example_output.json).

| Scenario ID | Case | Expected | Actual | `human_review_required` | Match |
| --- | --- | --- | --- | --- | --- |
| `t12-phishing-complete` | Normal (complete + matching MFA/training control) | `PASS` | `PASS` | `true` | Yes |
| `t12-sqli-unrelated-control` | Boundary (SQLi threat + DDoS rate-limit control) | `FLAG_FOR_REVIEW` | `FLAG_FOR_REVIEW` | `true` | Yes |
| `t12-ransomware-missing-asset` | Failure (missing `asset`) | `FAIL` | `FAIL` | `true` | Yes |

## Runs checked

- `python3 ./applied-labs/r34-t007/example.py --verify-worked` (saved in [`actual_example_output.json`](./actual_example_output.json)): evaluated 3 scenarios (`passed: 1`, `flagged_for_review: 1`, `failed: 1`, `worked_regression.checked: 3`, `worked_regression.mismatches: 0`), `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t007 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 13 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t007/example.py --require-pass` exited with `EXIT_CODE=1` on the mixed 3-scenario fixture.
  - A deliberate wrong assertion (`assertEqual(res.status, example.STATUS_PASS)` when `asset` is empty) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
