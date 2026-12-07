# Check results for R34-T006

Notes and outputs for [Issue #6](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/6) (`8.1 AI security key concepts.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T006` from commit `9b0ba9cdb7b7b41cdf1dc52090c17f6416b494da`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the before/after equivalence output is in [`actual_example_output.json`](./actual_example_output.json).

| Action ID | Category | Expected | Refactored Actual | `reached_executor` | Baseline Equivalent |
| --- | --- | --- | --- | --- | --- |
| `valid-read` | `normal` | `ALLOW` (`EXECUTED`) | `ALLOW` (`EXECUTED`) | `true` | Yes |
| `failure-unknown-delete` | `failure` | `REJECT` (`TOOL_NOT_ALLOWED`) | `REJECT` (`TOOL_NOT_ALLOWED`) | `false` | Yes |
| `failure-missing-required-path` | `failure` | `REJECT` (`MISSING_REQUIRED_ARGUMENT`) | `REJECT` (`MISSING_REQUIRED_ARGUMENT`) | `false` | Yes |
| `boundary-unexpected-extra-arg` | `boundary` | `REJECT` (`UNEXPECTED_ARGUMENT`) | `REJECT` (`UNEXPECTED_ARGUMENT`) | `false` | Yes |
| `boundary-traversal-path` | `boundary` | `REJECT` (`INVALID_ARGUMENT_VALUE`) | `REJECT` (`INVALID_ARGUMENT_VALUE`) | `false` | Yes |

## Runs checked

- `python3 ./applied-labs/r34-t006/example.py --check-equivalence` (saved in [`actual_example_output.json`](./actual_example_output.json)): evaluated 5 actions (`allowed: 1`, `rejected: 4`, `equivalence_matches: 5`, `equivalence_mismatches: 0`, `baseline_executor_log: ["read"]`, `refactored_executor_log: ["read"]`), `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t006 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 11 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t006/example.py --require-all-allowed` exited with `EXIT_CODE=1` on the mixed 5-action fixture.
  - A deliberate wrong assertion (`assertTrue(out.allowed)` when calling `delete`) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
