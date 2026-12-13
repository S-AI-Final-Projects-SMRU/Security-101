# Check results for R34-T009

Notes and outputs for [Issue #9](https://github.com/S-AI-Final-Projects-SMRU/Security-101/issues/9) (`7.2 Data security capabilities.md`).

## Tool versions

From [`tool_versions.txt`](./tool_versions.txt):
- `python3`: `Python 3.15.2` (standard library only)
- `git`: `git version 2.54.0 (Apple Git-157)`
- OS: `Darwin 27.2.0 arm64`
- Branch: `R34-T009` from commit `226eece23cc6f8a54927af43ce23c97195bf0bdb`

## Expected vs actual results

Inputs and expected verdicts are in [`inputs_and_expected.json`](./inputs_and_expected.json), and the validation + 3-policy evaluation output is in [`actual_example_output.json`](./actual_example_output.json).

| Config ID | Category | Expected | Strict Actual | `launched_process` | Match |
| --- | --- | --- | --- | --- | --- |
| `valid-local-server` | `normal` | `VALID` (`CONFIG_VALID_REDACTED`) | `VALID` (`CONFIG_VALID_REDACTED`) | `false` | Yes |
| `invalid-missing-command` | `failure` | `INVALID` (`MISSING_COMMAND`) | `INVALID` (`MISSING_COMMAND`) | `false` | Yes |
| `invalid-string-args` | `failure` | `INVALID` (`ARGS_NOT_ARRAY`) | `INVALID` (`ARGS_NOT_ARRAY`) | `false` | Yes |
| `boundary-undeclared-env-key` | `boundary` | `INVALID` (`UNDECLARED_ENV_KEY`) | `INVALID` (`UNDECLARED_ENV_KEY`) | `false` | Yes |

### 3-Policy Evaluation Comparison

| Policy | Correctness | `secret_leaks` | `process_launches` | Report Bytes |
| --- | --- | --- | --- | --- |
| `strict_explicit_env` | `1.0` (`4/4`) | `0` | `0` | `1281` |
| `schema_only_any_key` | `0.75` (`3/4`) | `0` | `0` | `1343` |
| `key_count_only_redacted` | `1.0` (`4/4`) | `0` | `0` | `1202` |

## Runs checked

- `python3 ./applied-labs/r34-t009/example.py --check-contract` (saved in [`actual_example_output.json`](./actual_example_output.json)): `valid: 1`, `invalid: 3`, `secret_leaks: 0`, `process_launches: 0`, `correctness_rate: 1.0`, `EXIT_CODE=0`.
- `python3 -m unittest discover -s ./applied-labs/r34-t009 -p "test_*.py" -v` (saved in [`unittest_discover_output.txt`](./unittest_discover_output.txt)): ran 11 tests, all passed, `EXIT_CODE=0`.
- Failure exit checks (saved in [`failure_exit_checks.txt`](./failure_exit_checks.txt)):
  - `python3 ./applied-labs/r34-t009/example.py --require-all-valid` exited with `EXIT_CODE=1` on the mixed 4-config fixture.
  - A deliberate wrong assertion (`assertTrue(res.valid)` on `invalid-string-args`) ran 1 test, failed (`FAILED (failures=1)`), and exited with `EXIT_CODE=1`.
