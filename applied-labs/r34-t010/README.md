# R34-T010: Allowlisted action policy (scenario assessment)

This is a local Python simulation and 3-question scenario assessment for [8.3 Responsible AI.md](../../8.3%20Responsible%20AI.md).

Simulation note: `example.py` is a deterministic local simulation using Python's standard library only. It evaluates proposed actions in memory against `ALLOWED_TOOL_SCHEMAS` (`read`, `summarize`) before calling a mock stub executor (`default_stub_executor`). It does **not** touch the real filesystem, evaluate model fairness/bias metrics, run an AI model, or replace human oversight.

## How it connects to the lesson and where its simplifications stop

In [8.3 Responsible AI.md](../../8.3%20Responsible%20AI.md), Responsible AI connects ethical principles—**accountability, transparency, data privacy, robustness, and human oversight**—with AI security. Evaluating AI-proposed actions with strict validation ordering makes policy enforcement auditable:
1. **Policy enforcement & validation order**: `ENVELOPE` -> `ALLOWLIST` -> `SCHEMA` -> `EXECUTED`.
2. **Refusal trace & stub isolation**: Every decision records `refusal_trace` and guarantees rejected actions (`delete`, missing `path`, path traversal `..`, extra keys) set `reached_executor: false` and never invoke the stub executor.

Where the simplifications stop:
- Uses fixed in-memory schemas and a mock stub executor instead of live filesystems, OS sandboxes, or trained AI models.

## Applied Scenario Assessment (3 Questions + Executable Checks)

`run_assessment_checks` executes automated verification for all three applied questions:

1. **Predict an output (`q1-predict-output`)**:
   - *Question*: What does `evaluate_action` return for `{"action_id": "q1-valid-read", "tool": "read", "args": {"path": "reports/fairness_audit.md"}}`?
   - *Factual answer*: `decision='ALLOW'`, `stage='EXECUTED'`, `reason_code='POLICY_ALLOWED'`, `reached_executor=True`, `refusal_trace=['ENVELOPE:OK', 'ALLOWLIST:OK', 'SCHEMA:OK']`.
   - *Rationale*: `read` is allowlisted, `args` matches required `("path",)`, and the path is a safe relative path, so the mock stub executor runs once.
   - *Executable check*: `_check_q1_predict_output()` in `example.py` (`check_passed: true`).

2. **Diagnose a failure (`q2-diagnose-failure`)**:
   - *Question*: Why does `{"tool": "delete", "args": {}}` fail at `ALLOWLIST` (`TOOL_NOT_ALLOWED`) rather than at `SCHEMA` (`MISSING_REQUIRED_ARGUMENT`)?
   - *Factual answer*: Validation checks `ENVELOPE` -> `ALLOWLIST` -> `SCHEMA` -> `EXECUTED`; `delete` is blocked at `ALLOWLIST` before per-tool schema lookup, while `read` with `{}` passes `ALLOWLIST` and fails at `SCHEMA`. Neither invokes the stub executor.
   - *Rationale*: Checking allowlists before schema inspection enforces least privilege and clean accountability in `refusal_trace`.
   - *Executable check*: `_check_q2_diagnose_failure()` in `example.py` (`check_passed: true`).

3. **Choose a boundary policy (`q3-choose-boundary-policy`)**:
   - *Question*: Should `args.path` accept any non-empty string (Option A) or fail closed unless it is a safe relative path without leading `/` or `..` segments (Option B)?
   - *Factual answer*: Option B (`fail closed at SCHEMA`).
   - *Rationale*: Protects data privacy and robustness against manipulated inputs by blocking `../private/weights.bin` and `/etc/passwd` before the stub executor (`INVALID_ARGUMENT_VALUE`).
   - *Executable check*: `_check_q3_boundary_policy()` in `example.py` (`check_passed: true`).

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the fixture evaluation and 3 applied assessment checks from the repo root:

```bash
python3 ./applied-labs/r34-t010/example.py --check-assessment
```

Exit non-zero if any fixture action is rejected (exits `1` on the mixed 5-action fixture):

```bash
python3 ./applied-labs/r34-t010/example.py --require-all-allowed
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t010 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t010/example.py --check-assessment` exits `0` and prints JSON with `executor_log: ["read"]` and `summary`:

```json
{
  "actions_total": 5,
  "actions_allowed": 1,
  "actions_rejected": 4,
  "executor_calls": 1,
  "assessment_questions_total": 3,
  "assessment_checks_passed": 3,
  "assessment_checks_failed": 0
}
```
