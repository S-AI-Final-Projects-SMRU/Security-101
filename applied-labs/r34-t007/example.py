"""R34-T007: Worked security-scenario rubric for 1.2 Common cybersecurity threats.

Implements a deterministic local structural rubric checker using Python's
standard library only for three fictional Module 1.2 threat scenarios
(asset, threat, control, residual_risk). Includes step-by-step worked traces
and worked-example regression verification. Human review remains required.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

REQUIRED_FIELDS: tuple[str, ...] = ("asset", "threat", "control", "residual_risk")

STATUS_PASS = "PASS"
STATUS_FLAG_FOR_REVIEW = "FLAG_FOR_REVIEW"
STATUS_FAIL = "FAIL"

SIMULATION_MODE = "local_simulation_worked_example_rubric"
LESSON_ITEM = "1.2 Common cybersecurity threats.md"
RUBRIC_LIMITATIONS = (
    "Local deterministic simulation using Python's standard library only. Checks required fields "
    "and bounded Module 1.2 keyword-domain alignment. Human review remains required to judge "
    "explanation quality, threat likelihood, and residual-risk acceptability. No live threat "
    "feed, MITRE ATT&CK API, AI model, or hardware tool is used."
)


@dataclass(frozen=True)
class ThreatDomain:
    """Maps a Lesson 1.2 threat category to distinct threat and control terms."""

    lesson_topic: str
    threat_terms: tuple[str, ...]
    control_terms: tuple[str, ...]


LESSON_THREAT_DOMAINS: dict[str, ThreatDomain] = {
    "phishing_social_engineering": ThreatDomain(
        lesson_topic="1.2 Phishing & Social Engineering",
        threat_terms=(
            "phishing",
            "deceptive emails",
            "social engineering",
            "credential harvesting",
        ),
        control_terms=(
            "phishing-resistant mfa",
            "multi-factor authentication",
            "mfa",
            "security awareness training",
            "email authentication",
        ),
    ),
    "sql_injection": ThreatDomain(
        lesson_topic="1.2 SQL Injection",
        threat_terms=(
            "sql injection",
            "malicious sql",
            "sqli",
            "dump customer tables",
        ),
        control_terms=(
            "parameterized queries",
            "prepared statements",
            "input validation",
            "orm parameterization",
        ),
    ),
    "ransomware_malware": ThreatDomain(
        lesson_topic="1.2 Malware & Ransomware",
        threat_terms=(
            "ransomware",
            "malware",
            "trojans",
            "worm encrypting",
            "encrypting shared",
        ),
        control_terms=(
            "immutable backups",
            "offline backups",
            "anti-malware",
            "endpoint detection",
            "application allowlisting",
        ),
    ),
    "dos_ddos": ThreatDomain(
        lesson_topic="1.2 DoS and DDoS",
        threat_terms=(
            "ddos",
            "denial of service",
            "traffic flood",
            "volumetric flood",
        ),
        control_terms=(
            "ddos volumetric traffic scrubbing",
            "traffic scrubbing",
            "rate limiting",
            "anycast mitigation",
        ),
    ),
}


DEFAULT_SCENARIOS: tuple[dict[str, str], ...] = (
    {
        "scenario_id": "t12-phishing-complete",
        "lesson_section": "1.2 Phishing & Social Engineering",
        "asset": "Corporate employee email accounts and SSO login portal",
        "threat": "Targeted phishing emails tricking staff into submitting login passwords",
        "control": "Enforce phishing-resistant MFA and run regular security awareness training",
        "residual_risk": (
            "Sophisticated social engineering can still target helpdesk recovery flows; "
            "requires human review of account-recovery checks."
        ),
    },
    {
        "scenario_id": "t12-sqli-unrelated-control",
        "lesson_section": "1.2 SQL Injection",
        "asset": "Public e-commerce checkout search API backed by customer database",
        "threat": "SQL injection payloads entered in search fields to dump customer tables",
        "control": "Enable DDoS volumetric traffic scrubbing and edge rate limiting",
        "residual_risk": (
            "Database queries remain exposed because volumetric rate limiting does not "
            "parameterize or sanitize SQL statements."
        ),
    },
    {
        "scenario_id": "t12-ransomware-missing-asset",
        "lesson_section": "1.2 Malware & Ransomware",
        "asset": "",
        "threat": "Ransomware worm encrypting shared departmental files and demanding payment",
        "control": "Maintain offline immutable backups and deploy endpoint anti-malware detection",
        "residual_risk": (
            "Lateral spread before containment can still cause temporary downtime during "
            "backup restoration."
        ),
    },
)


EXPECTED_WORKED_RESULTS: dict[str, dict[str, Any]] = {
    "t12-phishing-complete": {
        "status": STATUS_PASS,
        "missing_fields": [],
        "matched_threat_domains": ["phishing_social_engineering"],
        "matched_control_domains": ["phishing_social_engineering"],
        "human_review_required": True,
    },
    "t12-sqli-unrelated-control": {
        "status": STATUS_FLAG_FOR_REVIEW,
        "missing_fields": [],
        "matched_threat_domains": ["sql_injection"],
        "matched_control_domains": ["dos_ddos"],
        "human_review_required": True,
    },
    "t12-ransomware-missing-asset": {
        "status": STATUS_FAIL,
        "missing_fields": ["asset"],
        "matched_threat_domains": ["ransomware_malware"],
        "matched_control_domains": ["ransomware_malware"],
        "human_review_required": True,
    },
}


@dataclass(frozen=True)
class RubricResult:
    """Structured rubric result plus worked input-to-output trace for one scenario."""

    scenario_id: str
    lesson_section: str
    status: str
    missing_fields: list[str]
    matched_threat_domains: list[str]
    matched_control_domains: list[str]
    human_review_required: bool
    worked_steps: list[str]
    rubric_reason: str


def _normalize_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.strip().lower().split())


def _contains_term(normalized_text: str, term: str) -> bool:
    pattern = rf"(?<!\w){re.escape(term.lower())}(?!\w)"
    return re.search(pattern, normalized_text) is not None


def _match_domains(normalized_text: str, *, use_control_terms: bool) -> list[str]:
    matched: list[str] = []
    for domain_name, domain in LESSON_THREAT_DOMAINS.items():
        terms = domain.control_terms if use_control_terms else domain.threat_terms
        if any(_contains_term(normalized_text, term) for term in terms):
            matched.append(domain_name)
    return matched


def evaluate_scenario(raw_scenario: Mapping[str, Any]) -> RubricResult:
    """Evaluate one fictional scenario and record a worked step-by-step trace."""
    if not isinstance(raw_scenario, Mapping):
        raise TypeError("Scenario entry must be a mapping/object.")

    scenario_id = str(raw_scenario.get("scenario_id") or "unnamed-scenario").strip()
    lesson_section = str(raw_scenario.get("lesson_section") or LESSON_ITEM).strip()

    missing_fields = [
        field for field in REQUIRED_FIELDS if not _normalize_text(raw_scenario.get(field))
    ]
    threat_text = _normalize_text(raw_scenario.get("threat"))
    control_text = _normalize_text(raw_scenario.get("control"))

    threat_domains = _match_domains(threat_text, use_control_terms=False) if threat_text else []
    control_domains = _match_domains(control_text, use_control_terms=True) if control_text else []

    steps: list[str] = []
    if missing_fields:
        missing_str = ", ".join(missing_fields)
        steps.append(f"1. required_fields: missing [{missing_str}] -> FAIL")
        steps.append(
            f"2. threat_domains={threat_domains}, control_domains={control_domains} (not sufficient without required fields)"
        )
        steps.append("3. human_review_required=True")
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FAIL,
            missing_fields=missing_fields,
            matched_threat_domains=threat_domains,
            matched_control_domains=control_domains,
            human_review_required=True,
            worked_steps=steps,
            rubric_reason=(
                f"Structural check failed: missing required field(s) [{missing_str}]. "
                "Scenario evidence requires asset, threat, control, and residual_risk."
            ),
        )

    steps.append("1. required_fields: all present [asset, threat, control, residual_risk]")
    steps.append(f"2. matched_threat_domains={threat_domains}; matched_control_domains={control_domains}")

    if not threat_domains:
        steps.append("3. alignment: no known local threat domain matched -> FLAG_FOR_REVIEW")
        steps.append("4. human_review_required=True")
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FLAG_FOR_REVIEW,
            missing_fields=[],
            matched_threat_domains=[],
            matched_control_domains=control_domains,
            human_review_required=True,
            worked_steps=steps,
            rubric_reason=(
                "Flagged for review: threat phrasing falls outside the bounded local "
                "Lesson 1.2 keyword list; human reviewer must verify control relevance."
            ),
        )

    aligned_domains = sorted(set(threat_domains) & set(control_domains))
    if not aligned_domains:
        control_desc = ", ".join(control_domains) if control_domains else "no recognized domain"
        threat_desc = ", ".join(threat_domains)
        steps.append(f"3. alignment: empty intersection ({threat_domains} & {control_domains}) -> FLAG_FOR_REVIEW")
        steps.append("4. human_review_required=True")
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FLAG_FOR_REVIEW,
            missing_fields=[],
            matched_threat_domains=threat_domains,
            matched_control_domains=control_domains,
            human_review_required=True,
            worked_steps=steps,
            rubric_reason=(
                f"Flagged for review: stated control ({control_desc}) is unrelated to "
                f"named threat domain(s) ({threat_desc})."
            ),
        )

    steps.append(f"3. alignment: matched {aligned_domains} -> PASS")
    steps.append("4. human_review_required=True (checker verifies structure only, not explanation quality)")
    return RubricResult(
        scenario_id=scenario_id,
        lesson_section=lesson_section,
        status=STATUS_PASS,
        missing_fields=[],
        matched_threat_domains=threat_domains,
        matched_control_domains=control_domains,
        human_review_required=True,
        worked_steps=steps,
        rubric_reason=(
            f"Structural rubric passed for aligned domain(s) ({', '.join(aligned_domains)}); "
            "human review still required to judge explanation rationale and residual risk."
        ),
    )


def evaluate_scenarios(
    scenarios: Sequence[Mapping[str, Any]],
    *,
    expected_by_id: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate scenarios and optionally check actual vs worked expected outputs."""
    if not isinstance(scenarios, Sequence) or isinstance(scenarios, (str, bytes)):
        raise TypeError("Scenarios input must be a sequence of scenario objects.")

    results = [evaluate_scenario(item) for item in scenarios]
    regression_mismatches: list[dict[str, Any]] = []
    if expected_by_id is not None:
        for res in results:
            expected = expected_by_id.get(res.scenario_id)
            if expected is None:
                continue
            for field in (
                "status",
                "missing_fields",
                "matched_threat_domains",
                "matched_control_domains",
                "human_review_required",
            ):
                if field in expected and getattr(res, field) != expected[field]:
                    regression_mismatches.append(
                        {
                            "scenario_id": res.scenario_id,
                            "field": field,
                            "expected": expected[field],
                            "actual": getattr(res, field),
                        }
                    )

    counts = {
        "total": len(results),
        "passed": sum(1 for r in results if r.status == STATUS_PASS),
        "flagged_for_review": sum(1 for r in results if r.status == STATUS_FLAG_FOR_REVIEW),
        "failed": sum(1 for r in results if r.status == STATUS_FAIL),
    }

    report: dict[str, Any] = {
        "lab": "R34-T007",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "limitations": RUBRIC_LIMITATIONS,
        "summary": counts,
        "results": [asdict(result) for result in results],
    }
    if expected_by_id is not None:
        report["worked_regression"] = {
            "checked": len([r for r in results if r.scenario_id in expected_by_id]),
            "mismatches": len(regression_mismatches),
            "details": regression_mismatches,
        }
    return report


def load_scenarios_from_file(path: Path) -> list[Mapping[str, Any]]:
    """Load scenarios from a JSON array or {'scenarios': [...]} object."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, Mapping) and "scenarios" in payload:
        payload = payload["scenarios"]
    if not isinstance(payload, list):
        raise ValueError("Input JSON must be a list of scenario objects or {'scenarios': [...]}.")
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Worked Module 1.2 security-scenario rubric checker for R34-T007 "
            "(simulation only; no live API, feed, or model)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing scenarios (defaults to built-in 3-scenario worked fixture).",
    )
    parser.add_argument(
        "--verify-worked",
        action="store_true",
        help="Compare evaluated results against EXPECTED_WORKED_RESULTS and exit 1 on mismatch.",
    )
    parser.add_argument(
        "--require-pass",
        action="store_true",
        help="Exit non-zero (1) if any evaluated scenario does not receive status PASS.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        scenarios: Sequence[Mapping[str, Any]] = (
            load_scenarios_from_file(args.input) if args.input is not None else DEFAULT_SCENARIOS
        )
        expected = EXPECTED_WORKED_RESULTS if args.verify_worked else None
        report = evaluate_scenarios(scenarios, expected_by_id=expected)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    if args.verify_worked and report["worked_regression"]["mismatches"] > 0:
        return 1
    if args.require_pass and report["summary"]["passed"] != report["summary"]["total"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
