# Check results for R34-T002

Notes and outputs for [Issue #2](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/2) (`2.3 IAM capabilities.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T002` from commit `b0a31ff7ebb9983d24bcdc6a38a4d008e6e89d0c`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the script output is in [`actual_example_output.json`](./actual_example_output.json).

| Case ID | Category | Tuple `(role, action, resource)` | Expected | Actual | `reason_code` | Match |
| --- | --- | --- | --- | --- | --- | --- |
| `valid-reader-read-public` | `valid` | `("reader", "read", "public")` | `ALLOW` | `ALLOW` | `EXPLICIT_ALLOW` | Yes |
| `boundary-reader-write-public` | `boundary` | `("reader", "write", "public")` | `DENY` | `DENY` | `DEFAULT_DENY` | Yes |
| `boundary-explicit-deny-overrides-allow` | `boundary` | `("editor", "read", "restricted")` | `DENY` | `DENY` | `EXPLICIT_DENY_OVERRIDES_ALLOW` | Yes |
| `invalid-unknown-role` | `invalid` | `("guest", "read", "public")` | `DENY` | `DENY` | `UNKNOWN_ROLE_DENIED` | Yes |
| `invalid-empty-role` | `invalid` | `("", "read", "public")` | `DENY` | `DENY` | `INVALID_REQUEST` | Yes |

## Runs checked

- `python3 ./applied-labs/r34-t002/example.py --check-expected` (saved in [`actual_example_output.json`](./actual_example_output.json)): evaluated 5 cases (`allowed: 1`, `denied: 4`, `expected_checked: 5`, `expected_mismatches: 0`), `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t002 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 16 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t002/example.py --require-allow` exited with `EXIT_CODE=1` on the mixed 5-case fixture.
  - `python3 ./applied-labs/r34-t002/example.py --input <wrong_expectation.json> --check-expected` exited with `EXIT_CODE=1` (`expected_mismatches: 1`).
  - A deliberate wrong assertion (`assertEqual(res.decision, example.DECISION_ALLOW)` on `boundary-explicit-deny-overrides-allow`) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
