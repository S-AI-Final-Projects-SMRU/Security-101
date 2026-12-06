# Check results for R34-T003

Notes and outputs for [Issue #3](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/3) (`4.3 SecOps capabilities.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T003` from commit `077589363e489f348992410196445242f59e2864`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the two-approach comparison output is in [`actual_example_output.json`](./actual_example_output.json).

| Call ID | Category | Expected | Direct Actual | `executed_tool` | Approaches Agree |
| --- | --- | --- | --- | --- | --- |
| `valid-add` | `normal` | `ok: true`, `result: 5` | `ok: true`, `result: 5` | `"add"` | Yes |
| `valid-multiply` | `normal` | `ok: true`, `result: 6` | `ok: true`, `result: 6` | `"multiply"` | Yes |
| `boundary-negative-float-add` | `boundary` | `ok: true`, `result: 0.0` | `ok: true`, `result: 0.0` | `"add"` | Yes |
| `invalid-unknown-tool` | `failure` | `ok: false`, `UNKNOWN_TOOL` | `ok: false`, `UNKNOWN_TOOL` | `null` | Yes |
| `invalid-string-a` | `failure` | `ok: false`, `INVALID_ARGUMENTS` | `ok: false`, `INVALID_ARGUMENTS` | `null` | Yes |
| `boundary-bool-arg` | `boundary` | `ok: false`, `INVALID_ARGUMENTS` | `ok: false`, `INVALID_ARGUMENTS` | `null` | Yes |
| `invalid-malformed-json` | `failure` | `ok: false`, `INVALID_JSON` | `ok: false`, `INVALID_JSON` | `null` | Yes |

## Runs checked

- `python3 ./applied-labs/r34-t003/example.py --check-comparison` (saved in [`actual_example_output.json`](./actual_example_output.json)): evaluated 7 identical inputs (`succeeded: 3`, `failed: 4`, `executions_count: 3`, `executions_blocked: 4`, `comparison_matches: 7`, `comparison_mismatches: 0`), `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t003 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 13 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t003/example.py --require-ok` exited with `EXIT_CODE=1` on the mixed 7-case fixture.
  - `python3 ./applied-labs/r34-t003/example.py --input <wrong_expected.json> --check-comparison` exited with `EXIT_CODE=1` (`comparison_mismatches: 1`).
  - A deliberate wrong assertion (`assertEqual(res.result, 6)` for `add(2, 3)`) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
