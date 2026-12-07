# R34-T006: Allowlisted action policy (refactor the teaching example)

This is a local Python simulation for [8.1 AI security key concepts.md](../../8.1%20AI%20security%20key%20concepts.md) demonstrating allowlisted action policy enforcement, ordered validation, refusal traces, and refactoring out one named responsibility (`validate_action_policy`) while proving exact before/after equivalence.

Simulation note: `example.py` is a deterministic local simulation using Python's standard library only. It uses an in-memory allowlist, per-tool argument schemas, and a mock stub executor (`default_stub_executor`). It does **not** touch the real filesystem, invoke an AI model, enforce OS sandboxing, or claim trained-model robustness.

## How it connects to the lesson and where its simplifications stop

In [8.1 AI security key concepts.md](../../8.1%20AI%20security%20key%20concepts.md), AI systems face unique adversarial manipulation and expanded attack surfaces alongside traditional threat protection and data security requirements. When an AI proposes an action, policy enforcement must validate the proposal in strict order before any tool executes:
1. **Validation order**: `ENVELOPE` (mapping and non-empty `tool`) -> `ALLOWLIST` (`tool` in `ALLOWED_TOOL_SCHEMAS`, e.g., `read`, `summarize`) -> `SCHEMA` (required arguments present, no extra arguments, safe relative path without `..`) -> `EXECUTED` (stub executor).
2. **Refusal trace & stub isolation**: Rejected actions stop at the failing stage, record `refusal_trace`, set `reached_executor: false`, and never invoke the stub executor.
3. **Extracted responsibility & equivalence**: `evaluate_action_baseline` implements the complete baseline inline; `validate_action_policy` extracts pure policy/schema evaluation so `evaluate_action_refactored` handles only stub execution after policy approval; `verify_baseline_refactored_equivalence` verifies identical outputs and executor logs across all fixture actions.

Where the simplifications stop:
- No real file I/O, shell execution, LLM prompt pipeline, OS sandbox, or adversarial ML detector is implemented.
- Path checks inspect string syntax (`/` prefix and `..` segments) rather than real symlink/filesystem resolution.

## Built-in 5-action fixture (`DEFAULT_ACTIONS`)

| `action_id` | `category` | Input `(tool, args)` | Decision / `stage` | `reason_code` | Reached executor |
| --- | --- | --- | --- | --- | --- |
| `valid-read` | `normal` | `("read", {"path": "docs/policy.md"})` | `ALLOW` / `EXECUTED` | `POLICY_ALLOWED` | `true` |
| `failure-unknown-delete` | `failure` | `("delete", {"path": "docs/policy.md"})` | `REJECT` / `ALLOWLIST` | `TOOL_NOT_ALLOWED` | `false` |
| `failure-missing-required-path` | `failure` | `("read", {})` | `REJECT` / `SCHEMA` | `MISSING_REQUIRED_ARGUMENT` | `false` |
| `boundary-unexpected-extra-arg` | `boundary` | `("read", {"path": "docs/policy.md", "force": true})` | `REJECT` / `SCHEMA` | `UNEXPECTED_ARGUMENT` | `false` |
| `boundary-traversal-path` | `boundary` | `("read", {"path": "../secrets.txt"})` | `REJECT` / `SCHEMA` | `INVALID_ARGUMENT_VALUE` | `false` |

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run baseline vs refactored equivalence on the built-in fixture from the repo root:

```bash
python3 ./applied-labs/r34-t006/example.py --check-equivalence
```

Exit non-zero if any action is rejected (exits `1` on the mixed 5-action fixture):

```bash
python3 ./applied-labs/r34-t006/example.py --require-all-allowed
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t006 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t006/example.py --check-equivalence` exits `0` and prints JSON with `baseline_executor_log`, `refactored_executor_log`, and `summary`:

```json
{
  "lab": "R34-T006",
  "mode": "local_simulation_allowlisted_action_policy",
  "external_services": "none",
  "extracted_responsibility": "validate_action_policy",
  "baseline_executor_log": ["read"],
  "refactored_executor_log": ["read"],
  "summary": {
    "total": 5,
    "allowed": 1,
    "rejected": 4,
    "equivalence_matches": 5,
    "equivalence_mismatches": 0
  }
}
```
