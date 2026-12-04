# R34-T001: Security-scenario rubric

This is a small local Python example for [6.3 End of module quiz.md](../../6.3%20End%20of%20module%20quiz.md) covering Module 6 (Infrastructure security).

Simulation note: `example.py` is a local rule-based check built only with Python's standard library. It uses three fictional scenarios and a small Module 6 keyword list. It does not call any cloud CSPM/CNAPP service, scan real machines, or run a trained model.

## How it connects to the lesson and where it stops

In [6.1 Infrastructure security key concepts](../../6.1%20Infrastructure%20security%20key%20concepts.md) and [6.2 Infrastructure security capabilities](../../6.2%20Infrastructure%20security%20capabilities.md), we learn about patching, security hygiene, containers, vulnerability management, CSPM, and CNAPP. Encoding quiz answers with `asset`, `threat`, `control`, and `residual_risk` checks whether a student named what they are protecting, what can go wrong, a matching control, and what risk is left over.

Automated checks have clear limits here. The script can catch a missing field (`FAIL`) or flag a control from a totally different area (`FLAG_FOR_REVIEW`). Even when a scenario gets `PASS`, `human_review_required` stays `true` because a simple keyword check cannot tell if the written reasoning is good or if the residual risk is acceptable in real life. Anything phrased outside the small built-in keyword list is also flagged for human review instead of being guessed.

## Inputs and outputs

Each scenario uses these input fields:

| Input field | Type | Meaning in Module 6 |
| --- | --- | --- |
| `scenario_id` | `str` | Name of the fictional scenario |
| `lesson_section` | `str` | Related section from `6.1` or `6.2` |
| `asset` | `str` | Resource to protect (server, storage bucket, container). Missing or blank gives `FAIL`. |
| `threat` | `str` | Potential attack or failure targeting the asset |
| `control` | `str` | Security measure meant to reduce that threat |
| `residual_risk` | `str` | Remaining risk left for a human reviewer to judge |

Each evaluated result returns:

| Output field | Type | Meaning |
| --- | --- | --- |
| `status` | `str` | `PASS`, `FLAG_FOR_REVIEW`, or `FAIL` |
| `missing_fields` | `list[str]` | Required fields that were empty or missing |
| `matched_threat_domains` | `list[str]` | Local keyword domains matched from `threat` |
| `matched_control_domains` | `list[str]` | Local keyword domains matched from `control` |
| `human_review_required` | `bool` | Always `true` since a human must grade the explanation |
| `rubric_reason` | `str` | Short note explaining the structural result |

## Built-in fictional scenarios

1. `m6-patching-complete` -> `PASS`: Public Linux web server (`asset`), unpatched TLS bug (`threat`), OS patching and vulnerability scanning (`control`), plus a note on exposure before reboot (`residual_risk`).
2. `m6-cspm-unrelated-control` -> `FLAG_FOR_REVIEW`: Cloud object storage bucket (`asset`), public read cloud misconfiguration (`threat`), workstation 5-minute screen lock (`control` from `endpoint_hygiene`, unrelated to `cloud_posture`), plus a residual-risk note.
3. `m6-container-missing-asset` -> `FAIL`: Empty `asset` (`""`), container escape threat, namespace/cgroup/RBAC/image-scanning control, and host kernel residual risk.

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are needed.

Run the default 3-scenario fixture from the repo root:

```bash
python3 ./applied-labs/r34-t001/example.py
```

Exit non-zero if any scenario does not pass (exits `1` on the built-in mixed fixture, `0` if all scenarios pass):

```bash
python3 ./applied-labs/r34-t001/example.py --require-pass
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t001 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t001/example.py` prints JSON with `summary`:

```json
{
  "total": 3,
  "passed": 1,
  "flagged_for_review": 1,
  "failed": 1
}
```

The three statuses in order are `PASS` (`m6-patching-complete`), `FLAG_FOR_REVIEW` (`m6-cspm-unrelated-control`), and `FAIL` (`m6-container-missing-asset`), each with `"human_review_required": true`.
