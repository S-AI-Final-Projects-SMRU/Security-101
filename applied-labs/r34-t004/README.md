# R34-T004: Capability negotiation (invariant and state trace)

This is a local Python simulation for [3.2 Networking zero trust architecture.md](../../3.2%20Networking%20zero%20trust%20architecture.md) demonstrating capability discovery, set intersection, pre-dispatch feature gating, step-by-step state tracing, and state-to-output invariants.

Simulation note: `example.py` is a deterministic in-memory state machine built only with Python's standard library. It does **not** use real sockets, VLANs, TLS/E2E encryption, SASE/ZTNA gateways, MCP transport, or trained models.

## How it connects to the lesson and where its simplifications stop

In [3.2 Networking zero trust architecture.md](../../3.2%20Networking%20zero%20trust%20architecture.md), Zero Trust networks enforce least-privilege access across segmented zones and ZTNA/SASE boundaries so peers never gain broad implicit access.

This lab isolates the **capability negotiation and feature-gating boundary**:
- **Capability discovery**: Client and server declare their supported capabilities (`{"tools", "resources"}` vs `{"tools", "prompts"}`).
- **Intersection**: Only the intersection (`{"tools"}`) is negotiated; unshared capabilities (`resources`, `prompts`) are excluded from the active gate.
- **Pre-dispatch feature gating**: Invoking `tools` succeeds and dispatches (`dispatch_count` increments by `1`). Invoking `resources` (or calling before `negotiate()` finishes) is rejected **before dispatch** (`dispatched: false`, `dispatch_count` unchanged).
- **Intermediate state trace & invariants**: `NegotiationSession` records a `StateSnapshot` after every step (`init`, `discover`, `negotiate`, `invoke:*`), and `verify_state_invariants` proves the trace and final output agree on negotiated capabilities, gating, and dispatch counts.

Where the simplifications stop:
- No network segmentation, firewalls, VLANs, PKI/E2E encryption, or SASE/ZTNA policy engines from `3.2` are implemented.
- Capabilities are plain string sets with no protocol framing, identity tokens, versioning, or real remote handlers.

## Built-in fixture and trace summary

`DEFAULT_SCENARIOS` runs three scenarios:

| `scenario_id` | `category` | Client / Server sets | Negotiated set | Invocations & outcomes | Invariants |
| --- | --- | --- | --- | --- | --- |
| `baseline-tools-and-rejected-resources` | `normal_and_rejection` | `{"tools", "resources"}` / `{"tools", "prompts"}` | `["tools"]` | `tools` -> `ALLOW` (`dispatched: true`); `resources` -> `REJECT` (`dispatched: false`); `prompts` -> `REJECT` (`dispatched: false`) | Pass |
| `boundary-disjoint-sets` | `boundary` | `{"resources"}` / `{"prompts"}` | `[]` | `resources` -> `REJECT` (`dispatched: false`, `CAPABILITY_NOT_NEGOTIATED`) | Pass |
| `failure-invoke-before-negotiate` | `failure` | `{"tools", "resources"}` / `{"tools", "prompts"}` (`skip_negotiate: true`) | `[]` | `tools` -> `REJECT` (`dispatched: false`, `SESSION_NOT_NEGOTIATED`) | Pass |

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the fixture and verify all trace/output invariants from the repo root:

```bash
python3 ./applied-labs/r34-t004/example.py --check-invariants
```

Exit non-zero if any invocation is rejected before dispatch (exits `1` on the mixed 3-scenario fixture):

```bash
python3 ./applied-labs/r34-t004/example.py --require-all-allowed
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t004 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t004/example.py --check-invariants` exits `0` and prints JSON with `summary`:

```json
{
  "scenarios_total": 3,
  "invariants_passed": 3,
  "invariants_failed": 0,
  "invocations_total": 5,
  "invocations_allowed": 1,
  "invocations_rejected_before_dispatch": 4
}
```
