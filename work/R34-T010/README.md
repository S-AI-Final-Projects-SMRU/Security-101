# Check results for R34-T010

Notes and outputs for [Issue #10](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/10) (`8.3 Responsible AI.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T010` from commit `226eece23cc6f8a54927af43ce23c97195bf0bdb`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the policy + 3-question assessment output is in [`actual_example_output.json`](./actual_example_output.json).

| Action ID | Category | Expected | Actual | `reached_executor` | Match |
| --- | --- | --- | --- | --- | --- |
| `valid-read` | `normal` | `ALLOW` (`EXECUTED`) | `ALLOW` (`EXECUTED`) | `true` | Yes |
| `failure-unknown-delete` | `failure` | `REJECT` (`TOOL_NOT_ALLOWED`) | `REJECT` (`TOOL_NOT_ALLOWED`) | `false` | Yes |
| `failure-missing-required-path` | `failure` | `REJECT` (`MISSING_REQUIRED_ARGUMENT`) | `REJECT` (`MISSING_REQUIRED_ARGUMENT`) | `false` | Yes |
| `boundary-traversal-path` | `boundary` | `REJECT` (`INVALID_ARGUMENT_VALUE`) | `REJECT` (`INVALID_ARGUMENT_VALUE`) | `false` | Yes |
| `boundary-unexpected-extra-arg` | `boundary` | `REJECT` (`UNEXPECTED_ARGUMENT`) | `REJECT` (`UNEXPECTED_ARGUMENT`) | `false` | Yes |

### Applied Scenario Assessment Checks

| Question ID | Kind | `check_passed` |
| --- | --- | --- |
| `q1-predict-output` | `predict_output` | `true` |
| `q2-diagnose-failure` | `diagnose_failure` | `true` |
| `q3-choose-boundary-policy` | `choose_boundary_policy` | `true` |

## Runs checked

- `python3 ./applied-labs/r34-t010/example.py --check-assessment` (saved in [`actual_example_output.json`](./actual_example_output.json)): `actions_allowed: 1`, `actions_rejected: 4`, `executor_calls: 1`, `assessment_checks_passed: 3`, `assessment_checks_failed: 0`, `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t010 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 11 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t010/example.py --require-all-allowed` exited with `EXIT_CODE=1` on the mixed 5-action fixture.
  - A deliberate wrong assertion (`assertTrue(out.allowed)` when calling `delete`) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
