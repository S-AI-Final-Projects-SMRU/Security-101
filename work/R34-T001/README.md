# Check results for R34-T001

Notes and outputs for [Issue #1](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/1) (`6.3 End of module quiz.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T001` from commit `b0a31ff7ebb9983d24bcdc6a38a4d008e6e89d0c`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the script output is in [`actual_example_output.json`](./actual_example_output.json).

| Scenario ID | Case | Expected | Actual | `human_review_required` | Match |
| --- | --- | --- | --- | --- | --- |
| `m6-patching-complete` | Normal (complete + matching control) | `PASS` | `PASS` | `true` | Yes |
| `m6-cspm-unrelated-control` | Boundary (unrelated control) | `FLAG_FOR_REVIEW` | `FLAG_FOR_REVIEW` | `true` | Yes |
| `m6-container-missing-asset` | Failure (missing `asset`) | `FAIL` | `FAIL` | `true` | Yes |

## Runs checked

- `python3 -m unittest discover -s ./applied-labs/r34-t001 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 14 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t001/example.py --require-pass` exited with `EXIT_CODE=1` on the mixed fixture.
  - A deliberate wrong assertion (`assertEqual(res.status, "PASS")` when `asset` is empty) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
