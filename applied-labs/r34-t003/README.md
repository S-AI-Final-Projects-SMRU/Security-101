# R34-T003: Typed tool dispatch (two-approach comparison)

This is a local Python contract fixture for [4.3 SecOps capabilities.md](../../4.3%20SecOps%20capabilities.md) demonstrating allowlisted JSON tool dispatch, numeric argument schema validation, structured error envelopes, and fail-closed non-execution.

Simulation note: `example.py` is a deterministic local contract simulation using Python's standard library only. It is **not** a full MCP transport implementation and does not call any live SIEM, XDR, SOAR, LLM, cloud, or hardware service.

## How it connects to the lesson and where its simplifications stop

In [4.3 SecOps capabilities.md](../../4.3%20SecOps%20capabilities.md), SIEM, XDR, and SOAR tools automate security operations across integrated systems. Safe automation requires a strict boundary between untrusted JSON inputs and executable tool handlers:
- **Tool name & explicit allowlist**: Only `add` and `multiply` exist in `ALLOWED_TOOLS`; unknown tools (`delete_logs`) fail with `UNKNOWN_TOOL` and never run or fall back to another tool.
- **Argument schema**: Both `a` and `b` must be present with no extra keys, and each must be a finite `int` or `float` (rejecting strings like `"2"`, booleans like `True`, and `NaN`/`Infinity`).
- **Dispatch & non-execution guarantee**: Validation runs before handler lookup/execution, so any invalid call records `executed_tool: null` and appends nothing to `execution_trace`.
- **Error envelope**: Failures return a consistent structured JSON object (`ok: false`, `result: null`, `executed_tool: null`, `error: {code, message, details}`).

Where the simplifications stop:
- Uses two pure local arithmetic handlers (`add(a, b)` and `multiply(a, b)`) instead of live SIEM/XDR/SOAR actions or network/OS side effects.
- Does not implement MCP transport framing (stdio/HTTP/SSE), JSON-RPC capability negotiation, authentication, RBAC, sandboxing, or LLM tool selection.

## Two approaches compared on identical inputs

`compare_approaches` runs two independent evaluations against the identical 7-case `DEFAULT_FIXTURE`:
1. **Direct implementation (`dispatch_call`)**: Parses JSON input, checks the explicit `ALLOWED_TOOLS` registry and numeric schema, executes only validated handlers, and emits structured envelopes.
2. **Independent reference check (`evaluate_independent_reference`)**: Evaluates the same inputs using an explicit expected-result table (`REFERENCE_EXPECTED_TABLE`) paired with independent arithmetic calculation (`a + b` / `a * b`) for valid calls.

| `call_id` | `category` | Input | Direct result | Reference match | `executed_tool` |
| --- | --- | --- | --- | --- | --- |
| `valid-add` | `normal` | `{"tool": "add", "args": {"a": 2, "b": 3}}` | `ok: true`, `result: 5` | Yes | `"add"` |
| `valid-multiply` | `normal` | `{"tool": "multiply", "args": {"a": 2, "b": 3}}` | `ok: true`, `result: 6` | Yes | `"multiply"` |
| `boundary-negative-float-add` | `boundary` | `{"tool": "add", "args": {"a": -1.5, "b": 1.5}}` | `ok: true`, `result: 0.0` | Yes | `"add"` |
| `invalid-unknown-tool` | `failure` | `{"tool": "delete_logs", "args": {"a": 2, "b": 3}}` | `ok: false`, `UNKNOWN_TOOL` | Yes | `null` |
| `invalid-string-a` | `failure` | `{"tool": "add", "args": {"a": "2", "b": 3}}` | `ok: false`, `INVALID_ARGUMENTS` | Yes | `null` |
| `boundary-bool-arg` | `boundary` | `{"tool": "multiply", "args": {"a": true, "b": 3}}` | `ok: false`, `INVALID_ARGUMENTS` | Yes | `null` |
| `invalid-malformed-json` | `failure` | `"{bad json"` | `ok: false`, `INVALID_JSON` | Yes | `null` |

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the direct implementation and reference comparison from the repo root:

```bash
python3 ./applied-labs/r34-t003/example.py --check-comparison
```

Exit non-zero if any call fails validation/dispatch (exits `1` on the mixed 7-case fixture):

```bash
python3 ./applied-labs/r34-t003/example.py --require-ok
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t003 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t003/example.py --check-comparison` exits `0` and prints JSON with `execution_trace` and `summary`:

```json
{
  "lab": "R34-T003",
  "mode": "local_contract_typed_tool_dispatch",
  "external_services": "none",
  "execution_trace": ["add", "multiply", "add"],
  "summary": {
    "total": 7,
    "succeeded": 3,
    "failed": 4,
    "executions_count": 3,
    "executions_blocked": 4,
    "comparison_matches": 7,
    "comparison_mismatches": 0
  }
}
```
