# Check results for R34-T004

Notes and outputs for [Issue #4](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/4) (`3.2 Networking zero trust architecture.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T004` from commit `232e21136bd921973264520c3ab4c693f01df5f6`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the full state-trace + invariant output is in [`actual_example_output.json`](./actual_example_output.json).

| Scenario ID | Category | Negotiated | Dispatched | Decisions | Invariants Passed |
| --- | --- | --- | --- | --- | --- |
| `baseline-tools-and-rejected-resources` | `normal_and_rejection` | `["tools"]` | `["tools"]` | `ALLOW`, `REJECT`, `REJECT` | Yes |
| `boundary-disjoint-sets` | `boundary` | `[]` | `[]` | `REJECT` | Yes |
| `failure-invoke-before-negotiate` | `failure` | `[]` | `[]` | `REJECT` | Yes |

## Runs checked

- `python3 ./applied-labs/r34-t004/example.py --check-invariants` (saved in [`actual_example_output.json`](./actual_example_output.json)): evaluated 3 scenarios (`invariants_passed: 3`, `invariants_failed: 0`, `invocations_total: 5`, `invocations_allowed: 1`, `invocations_rejected_before_dispatch: 4`), `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t004 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 11 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t004/example.py --require-all-allowed` exited with `EXIT_CODE=1` on the mixed 3-scenario fixture.
  - A deliberate wrong assertion (`assertTrue(res['final_output']['invocations'][1]['dispatched'])` when calling unnegotiated `resources`) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
