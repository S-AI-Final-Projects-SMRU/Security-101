# R34-T008: Security-scenario rubric (failure and recovery)

This is a local Python simulation for [4.4 End of module quiz.md](../../4.4%20End%20of%20module%20quiz.md) covering Module 4 (Security operations) with a documented missing-data failure and clean recovery on the next valid scenario.

Simulation note: `example.py` is a deterministic local simulation using Python's standard library only. It checks three fictional Module 4 scenarios with bounded keyword-domain rules. It does **not** call any live SIEM, XDR, SOAR, AI model, or hardware system.

## How it connects to the lesson and where its simplifications stop

In [4.1 Security operations key concepts](../../4.1%20SecOps%20key%20concepts.md), [4.2 SecOps zero trust architecture](../../4.2%20SecOps%20zero%20trust%20architecture.md), and [4.3 SecOps capabilities](../../4.3%20SecOps%20capabilities.md), SecOps teams build centralized log collection, normalize events, correlate alerts in a SIEM, and isolate endpoint threats with XDR. Encoding quiz scenarios with `asset`, `threat`, `control`, and `residual_risk` checks whether an answer names the protected asset, threat, aligned SecOps control, and remaining risk.

Failure, error explanation, and recovery:
1. **Documented missing-data case (`m4-siem-missing-asset`)**: `asset` is empty (`""`). `evaluate_scenario` returns `FAIL`, `missing_fields: ["asset"]`, `error_code: "MISSING_REQUIRED_DATA"`, and explains that SecOps cannot scope log sources or containment targets without naming the asset.
2. **Clean recovery (`m4-soc-recovery-complete`)**: The immediately following valid scenario evaluates cleanly to `PASS` (`recovered_after_failure: true`, `failure_then_recovery_verified: true`) without state leakage from the prior failure.
3. **Unrelated control (`m4-xdr-unrelated-control`)**: Pairs an XDR lateral-movement threat with reception printer toner audits (`facility_inventory`), returning `FLAG_FOR_REVIEW`.

Where the simplifications stop:
- Automated checks verify structure and bounded keyword overlap only; `human_review_required` always remains `true` so a human still judges explanation depth and residual risk.

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the failure-and-recovery sequence from the repo root:

```bash
python3 ./applied-labs/r34-t008/example.py --require-recovery
```

Exit non-zero if any scenario fails to pass (exits `1` on the mixed 3-scenario fixture):

```bash
python3 ./applied-labs/r34-t008/example.py --require-pass
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t008 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t008/example.py --require-recovery` exits `0` and prints JSON with `summary`:

```json
{
  "total": 3,
  "passed": 1,
  "flagged_for_review": 1,
  "failed": 1,
  "failure_then_recovery_verified": true
}
```

The three statuses in order are `FAIL` (`m4-siem-missing-asset`), `PASS` (`m4-soc-recovery-complete`, `recovered_after_failure: true`), and `FLAG_FOR_REVIEW` (`m4-xdr-unrelated-control`), each with `"human_review_required": true`.
