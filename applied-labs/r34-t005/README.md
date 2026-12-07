# R34-T005: Security-scenario rubric (offline service adapter)

This is a local Python simulation for [7.3 End of module quiz.md](../../7.3%20End%20of%20module%20quiz.md) covering Module 7 (Data security) with an offline callable service adapter.

Simulation note: `example.py` is a deterministic local simulation using Python's standard library only. Threat-to-control alignment sits behind the callable `AlignmentAdapter` interface (`local_module7_alignment_adapter` by default) and makes **no** network, LLM, Purview, or DLP service calls.

## How it connects to the lesson and where its simplifications stop

In [7.1 Data security key concepts](../../7.1%20Data%20security%20key%20concepts.md) and [7.2 Data security capabilities](../../7.2%20Data%20security%20capabilities.md), students learn data classification, data lifecycle management, Data Loss Prevention (DLP), insider risk management, and data retention tooling. Encoding quiz scenarios with `asset`, `threat`, `control`, and `residual_risk` checks whether an answer names the data asset at risk, the exposure threat, an aligned control, and remaining risk.

Why an offline service adapter is used and what real-service behavior this mock does **not** establish:
- **Callable boundary**: `evaluate_scenario(..., alignment_adapter=...)` isolates external semantic grading behind `AlignmentAdapter(threat_text, control_text) -> AdapterAlignmentResult` so a deterministic local adapter runs offline while remaining swappable in tests.
- **Unestablished real-service behaviors**:
  1. Live HTTP/TLS transport, authentication tokens, timeouts, rate limits, or outages of a remote grading/LLM or Purview/DLP API.
  2. Semantic judgment of paraphrased or domain-novel explanations outside the fixed local keyword table (`human_review_required` always stays `true`).
  3. Actual enforcement or detection effectiveness of DLP, insider risk, or retention policies on real cloud drives, emails, or databases.

## Inputs, outputs, and built-in scenarios

Input fields per scenario: `scenario_id`, `lesson_section`, `asset`, `threat`, `control`, `residual_risk`.

Output fields per scenario result: `scenario_id`, `lesson_section`, `status` (`PASS`, `FLAG_FOR_REVIEW`, or `FAIL`), `missing_fields`, `matched_threat_domains`, `matched_control_domains`, `adapter_name`, `adapter_is_mock`, `human_review_required`, `rubric_reason`.

Built-in 3-scenario fixture (`DEFAULT_SCENARIOS`):

1. `m7-dlp-complete` -> `PASS`: Confidential HR payroll CSV exports (`asset`), unauthorized external sharing / email exfiltration (`threat`), DLP content inspection and sharing block (`control`), encrypted-archive residual risk (`residual_risk`).
2. `m7-retention-unrelated-control` -> `FLAG_FOR_REVIEW`: Archived customer tax records (`asset`), stale data kept beyond retention period (`threat`), lobby kiosk antivirus signature updates (`control` from `endpoint_antivirus`, unrelated to `data_lifecycle_retention`).
3. `m7-insider-missing-asset` -> `FAIL`: Empty `asset` (`""`), departing insider bulk downloading (`threat`), insider risk management alerts & audit trails (`control`), false-positive residual risk (`residual_risk`).

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the default 3-scenario fixture from the repo root:

```bash
python3 ./applied-labs/r34-t005/example.py
```

Exit non-zero if any scenario does not pass (exits `1` on the mixed 3-scenario fixture):

```bash
python3 ./applied-labs/r34-t005/example.py --require-pass
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t005 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t005/example.py` exits `0` and prints JSON with `summary`:

```json
{
  "total": 3,
  "passed": 1,
  "flagged_for_review": 1,
  "failed": 1
}
```

The three statuses in order are `PASS` (`m7-dlp-complete`), `FLAG_FOR_REVIEW` (`m7-retention-unrelated-control`), and `FAIL` (`m7-insider-missing-asset`), each with `"human_review_required": true` and `"mock_adapter.is_mock": true`.
