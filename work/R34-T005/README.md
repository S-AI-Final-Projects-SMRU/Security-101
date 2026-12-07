# Check results for R34-T005

Notes and outputs for [Issue #5](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/5) (`7.3 End of module quiz.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T005` from commit `9b0ba9cdb7b7b41cdf1dc52090c17f6416b494da`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the script output is in [`actual_example_output.json`](./actual_example_output.json).

| Scenario ID | Case | Expected | Actual | `adapter_is_mock` | `human_review_required` | Match |
| --- | --- | --- | --- | --- | --- | --- |
| `m7-dlp-complete` | Normal (complete + aligned DLP control) | `PASS` | `PASS` | `true` | `true` | Yes |
| `m7-retention-unrelated-control` | Boundary (unrelated antivirus control) | `FLAG_FOR_REVIEW` | `FLAG_FOR_REVIEW` | `true` | `true` | Yes |
| `m7-insider-missing-asset` | Failure (missing `asset`) | `FAIL` | `FAIL` | `true` | `true` | Yes |

## Runs checked

- `python3 ./applied-labs/r34-t005/example.py` (saved in [`actual_example_output.json`](./actual_example_output.json)): evaluated 3 scenarios (`passed: 1`, `flagged_for_review: 1`, `failed: 1`, `mock_adapter.is_mock: true`), `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t005 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 13 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t005/example.py --require-pass` exited with `EXIT_CODE=1` on the mixed 3-scenario fixture.
  - A deliberate wrong assertion (`assertEqual(res.status, example.STATUS_PASS)` when `asset` is empty) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
