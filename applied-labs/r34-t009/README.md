# R34-T009: Client-configuration validation and evaluation experiment

This is a local Python simulation for [7.2 Data security capabilities.md](../../7.2%20Data%20security%20capabilities.md) validating server-launch configurations (`command`, `args` array, explicit `env` keys), redacting secret values without launching any process, and comparing three controlled policy configurations.

Simulation note: `example.py` is a deterministic local simulation using Python's standard library only. It never spawns a child process (`launched_process: false` always) and does **not** connect to real DLP products, vaults, OS environment tables, or AI models.

## How it connects to the lesson and where its simplifications stop

In [7.2 Data security capabilities.md](../../7.2%20Data%20security%20capabilities.md), Data Loss Prevention (DLP) and insider risk tooling prevent sensitive credentials and data from leaking into logs or unauthorized outputs. Modeling launch-configuration validation reinforces two pre-execution controls:
1. **Launch & argument boundaries**: Empty `command` fails (`MISSING_COMMAND`); passing a single string (`"--port 8080"`) where an array is required fails (`ARGS_NOT_ARRAY`), avoiding ambiguous command splitting.
2. **Explicit environment keys & secret redaction**: Keys must use explicit `ENV_KEY` naming (`^[A-Z][A-Z0-9_]*$`) and every value is replaced with `"[REDACTED]"` before reporting (`secret_leaks: 0`), never launching a process.

Where the simplifications stop:
- No `subprocess` execution, OS shell parsing, KMS/vault secret injection, or live DLP scanner is used.

## Controlled 3-configuration evaluation experiment

`run_evaluation_experiment` evaluates all 3 controlled policies on the identical 4-record `DEFAULT_CONFIGS` fixture:

| Policy | Allowlist Enforced | Shows Redacted Keys | Strict Correctness | `secret_leaks` | Observed Trade-off |
| --- | --- | --- | --- | --- | --- |
| `strict_explicit_env` | Yes | Yes | `1.0` (`4/4`) | `0` | Blocks undeclared key `DEBUG_DUMP`; requires maintaining allowlist. |
| `schema_only_any_key` | No | Yes | `0.75` (`3/4`) | `0` | Avoids allowlist upkeep, but allows undeclared env keys through. |
| `key_count_only_redacted` | Yes | No | `1.0` (`4/4`) | `0` | Smallest serialized byte size, but hides key names from audit output. |

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the validation and 3-policy evaluation experiment from the repo root:

```bash
python3 ./applied-labs/r34-t009/example.py --check-contract
```

Exit non-zero if any record is invalid (exits `1` on the mixed 4-config fixture):

```bash
python3 ./applied-labs/r34-t009/example.py --require-all-valid
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t009 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t009/example.py --check-contract` exits `0` and prints JSON with `primary_summary` (`total: 4`, `valid: 1`, `invalid: 3`, `process_launches: 0`, `secret_leaks: 0`, `correctness_rate: 1.0`) and `experiment_comparison` across all three controlled configurations.
