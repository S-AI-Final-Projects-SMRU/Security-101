# R34-T007: Worked security-scenario rubric (1.2 Common cybersecurity threats)

This is a local Python worked example with regression checks for [1.2 Common cybersecurity threats.md](../../1.2%20Common%20cybersecurity%20threats.md).

Simulation note: `example.py` is a deterministic local simulation using Python's standard library only. It checks three fictional Lesson 1.2 scenarios with bounded keyword-domain rules. It does **not** query live CVE/MITRE feeds, run real scanners, or invoke a trained AI model.

## How it connects to the lesson and where its simplifications stop

In [1.2 Common cybersecurity threats.md](../../1.2%20Common%20cybersecurity%20threats.md), learners examine phishing, malware/ransomware, DoS/DDoS, SQL injection, social engineering, and MITRE ATT&CK defensive alignment. Encoding quiz answers with `asset`, `threat`, `control`, and `residual_risk` checks whether a response identifies the protected target, the threat from `1.2`, an aligned mitigation, and remaining risk.

Where the simplifications stop:
- Automated checks only verify required-field presence and bounded domain-term alignment (`PASS`, `FLAG_FOR_REVIEW`, `FAIL`).
- `human_review_required` always remains `true` because keyword matching cannot judge whether an explanation or residual-risk rationale is sound in a real environment.

## Worked input-to-output walkthrough

The worked fixture (`DEFAULT_SCENARIOS`) runs step-by-step through `evaluate_scenario` and is checked as a regression test in `test_example.py`:

### 1. `t12-phishing-complete` -> `PASS`
- **Input**:
  - `asset`: `"Corporate employee email accounts and SSO login portal"`
  - `threat`: `"Targeted phishing emails tricking staff into submitting login passwords"`
  - `control`: `"Enforce phishing-resistant MFA and run regular security awareness training"`
  - `residual_risk`: `"Sophisticated social engineering can still target helpdesk recovery flows; requires human review of account-recovery checks."`
- **Step-by-step evaluation**:
  1. All 4 required fields (`asset`, `threat`, `control`, `residual_risk`) are non-empty.
  2. `threat` matches `phishing_social_engineering`; `control` matches `phishing_social_engineering`.
  3. Intersection `["phishing_social_engineering"]` is non-empty -> `status: "PASS"`.
  4. `human_review_required: true` remains set for human grading of the rationale.

### 2. `t12-sqli-unrelated-control` -> `FLAG_FOR_REVIEW`
- **Input**:
  - `asset`: `"Public e-commerce checkout search API backed by customer database"`
  - `threat`: `"SQL injection payloads entered in search fields to dump customer tables"`
  - `control`: `"Enable DDoS volumetric traffic scrubbing and edge rate limiting"`
  - `residual_risk`: `"Database queries remain exposed because volumetric rate limiting does not parameterize or sanitize SQL statements."`
- **Step-by-step evaluation**:
  1. All 4 required fields are non-empty.
  2. `threat` matches `sql_injection`; `control` matches `dos_ddos`.
  3. Intersection `["sql_injection"] & ["dos_ddos"]` is empty -> `status: "FLAG_FOR_REVIEW"` (control is unrelated to the named threat).

### 3. `t12-ransomware-missing-asset` -> `FAIL`
- **Input**:
  - `asset`: `""`
  - `threat`: `"Ransomware worm encrypting shared departmental files and demanding payment"`
  - `control`: `"Maintain offline immutable backups and deploy endpoint anti-malware detection"`
  - `residual_risk`: `"Lateral spread before containment can still cause temporary downtime during backup restoration."`
- **Step-by-step evaluation**:
  1. `asset` is empty -> `missing_fields: ["asset"]` -> `status: "FAIL"` immediately, even though threat and control mention matching `ransomware_malware` terms.

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the worked example and verify exact expected regression verdicts from the repo root:

```bash
python3 ./applied-labs/r34-t007/example.py --verify-worked
```

Exit non-zero if any scenario fails to pass (exits `1` on the mixed 3-scenario fixture):

```bash
python3 ./applied-labs/r34-t007/example.py --require-pass
```

Run the regression and unit test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t007 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t007/example.py --verify-worked` exits `0` and prints JSON with `summary` and `worked_regression`:

```json
{
  "summary": {
    "total": 3,
    "passed": 1,
    "flagged_for_review": 1,
    "failed": 1
  },
  "worked_regression": {
    "checked": 3,
    "mismatches": 0
  }
}
```
