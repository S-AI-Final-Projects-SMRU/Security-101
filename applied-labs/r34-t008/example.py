"""R34-T008: Module 4 security-scenario rubric with documented failure and recovery.

Extends 4.4 End of module quiz.md using three fictional Module 4 (Security
operations) scenarios encoded as asset, threat, control, and residual_risk.
Exercises a documented missing-asset failure case first, explains the error,
and demonstrates clean recovery on the next valid input. Simulation only;
human review remains required.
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

SIMULATION_MODE = "local_simulation_failure_recovery_rubric"
LESSON_ITEM = "4.4 End of module quiz.md"
RUBRIC_LIMITATIONS = (
    "Local deterministic simulation using Python's standard library only. Checks required fields "
    "and bounded Module 4 keyword-domain alignment. Human review remains required to judge "
    "explanation quality, SOC alert thresholds, and residual-risk acceptability. No live SIEM, "
    "XDR, SOAR, AI model, or hardware device is used."
)


@dataclass(frozen=True)
class SecOpsDomain:
    """Maps a Module 4 SecOps concept to distinct threat and control keyword sets."""

    lesson_topic: str
    threat_terms: tuple[str, ...]
    control_terms: tuple[str, ...]


MODULE4_DOMAINS: dict[str, SecOpsDomain] = {
    "siem_log_monitoring": SecOpsDomain(
        lesson_topic="4.1 SOC & 4.2 Centralized log collection / 4.3 SIEM",
        threat_terms=(
            "unmonitored authentication failures",
            "log forwarding drops",
            "credential brute-force",
            "unnormalized log sources",
            "stealthy brute-force",
        ),
        control_terms=(
            "siem",
            "normalize authentication events",
            "soc correlation alerts",
            "heartbeat alerts",
            "tls syslog forwarding",
        ),
    ),
    "xdr_incident_response": SecOpsDomain(
        lesson_topic="4.3 XDR & 4.1 Incident response",
        threat_terms=(
            "lateral movement",
            "stolen local credentials",
            "multi-stage endpoint compromise",
            "xdr endpoint",
        ),
        control_terms=(
            "xdr",
            "endpoint telemetry",
            "automated containment",
            "incident response playbook",
            "edr isolation",
        ),
    ),
    "soar_automation": SecOpsDomain(
        lesson_topic="4.3 SOAR & 4.2 Security automation",
        threat_terms=(
            "alert fatigue",
            "delayed triage",
            "uncontained phishing alert",
        ),
        control_terms=(
            "soar",
            "orchestration playbook",
            "automated triage",
        ),
    ),
    "facility_inventory": SecOpsDomain(
        lesson_topic="Unrelated office logistics control",
        threat_terms=(
            "empty toner tray",
            "office supply shortage",
        ),
        control_terms=(
            "printer toner inventory",
            "toner inventory audits",
            "reception office",
        ),
    ),
}


DEFAULT_SCENARIOS: tuple[dict[str, str], ...] = (
    {
        "scenario_id": "m4-siem-missing-asset",
        "lesson_section": "4.2 Centralized log collection & 4.3 SIEM",
        "asset": "",
        "threat": "Unmonitored authentication failures when centralized log forwarding drops silently",
        "control": "Configure SIEM log-collection heartbeat alerts and TLS syslog forwarding",
        "residual_risk": (
            "Network partitions can delay log delivery until local spooling buffers catch up."
        ),
    },
    {
        "scenario_id": "m4-soc-recovery-complete",
        "lesson_section": "4.1 SOC & 4.2 Log normalization / 4.3 SIEM",
        "asset": "Production identity-provider servers forwarding authentication logs to the SOC SIEM",
        "threat": "Stealthy credential brute-force attempts spanning multiple unnormalized log sources",
        "control": "Normalize authentication events in the SIEM and trigger real-time SOC correlation alerts",
        "residual_risk": (
            "Low-and-slow password spraying below alert thresholds still requires periodic "
            "threat hunting and human review."
        ),
    },
    {
        "scenario_id": "m4-xdr-unrelated-control",
        "lesson_section": "4.3 XDR & 4.1 Incident response",
        "asset": "Corporate Windows and Linux endpoints enrolled in XDR monitoring",
        "threat": "Multi-stage XDR endpoint lateral movement using stolen local credentials",
        "control": "Schedule quarterly printer toner inventory audits in the reception office",
        "residual_risk": (
            "Endpoint lateral movement remains undetected because reception printer audits do "
            "not collect or correlate XDR telemetry."
        ),
    },
)


@dataclass(frozen=True)
class RubricResult:
    """Structured rubric result including error explanation and recovery metadata."""

    scenario_id: str
    lesson_section: str
    status: str
    missing_fields: list[str]
    matched_threat_domains: list[str]
    matched_control_domains: list[str]
    error_code: str | None
    error_explanation: str | None
    recovery_hint: str | None
    recovered_after_failure: bool
    human_review_required: bool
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
    for domain_name, domain in MODULE4_DOMAINS.items():
        terms = domain.control_terms if use_control_terms else domain.threat_terms
        if any(_contains_term(normalized_text, term) for term in terms):
            matched.append(domain_name)
    return matched


def evaluate_scenario(
    raw_scenario: Mapping[str, Any],
    *,
    prior_failed: bool = False,
) -> RubricResult:
    """Evaluate one Module 4 scenario and explain errors without poisoning later inputs."""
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

    if missing_fields:
        missing_str = ", ".join(missing_fields)
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FAIL,
            missing_fields=missing_fields,
            matched_threat_domains=threat_domains,
            matched_control_domains=control_domains,
            error_code="MISSING_REQUIRED_DATA",
            error_explanation=(
                f"Documented missing-data error: required field(s) [{missing_str}] are empty or "
                "missing. Without identifying the asset, SecOps cannot scope log sources, "
                "containment targets, or residual exposure."
            ),
            recovery_hint=(
                f"Provide non-empty string value(s) for [{missing_str}]; the checker isolates "
                "this failure so the next valid scenario evaluates cleanly."
            ),
            recovered_after_failure=False,
            human_review_required=True,
            rubric_reason=(
                f"Structural check failed: missing required field(s) [{missing_str}]."
            ),
        )

    if not threat_domains:
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FLAG_FOR_REVIEW,
            missing_fields=[],
            matched_threat_domains=[],
            matched_control_domains=control_domains,
            error_code="UNKNOWN_THREAT_DOMAIN",
            error_explanation=(
                "Threat phrasing falls outside the bounded local Module 4 keyword list."
            ),
            recovery_hint="Assign to a human SecOps reviewer to evaluate threat/control alignment.",
            recovered_after_failure=False,
            human_review_required=True,
            rubric_reason=(
                "Flagged for review: threat phrasing falls outside bounded local keywords."
            ),
        )

    aligned_domains = sorted(set(threat_domains) & set(control_domains))
    if not aligned_domains:
        control_desc = ", ".join(control_domains) if control_domains else "no recognized domain"
        threat_desc = ", ".join(threat_domains)
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FLAG_FOR_REVIEW,
            missing_fields=[],
            matched_threat_domains=threat_domains,
            matched_control_domains=control_domains,
            error_code="UNRELATED_CONTROL",
            error_explanation=(
                f"Stated control domain ({control_desc}) does not mitigate threat domain ({threat_desc})."
            ),
            recovery_hint="Replace with an aligned SecOps control or route to human review.",
            recovered_after_failure=False,
            human_review_required=True,
            rubric_reason=(
                f"Flagged for review: stated control ({control_desc}) is unrelated to "
                f"named threat domain(s) ({threat_desc})."
            ),
        )

    return RubricResult(
        scenario_id=scenario_id,
        lesson_section=lesson_section,
        status=STATUS_PASS,
        missing_fields=[],
        matched_threat_domains=threat_domains,
        matched_control_domains=control_domains,
        error_code=None,
        error_explanation=None,
        recovery_hint=None,
        recovered_after_failure=prior_failed,
        human_review_required=True,
        rubric_reason=(
            f"Structural rubric passed for aligned domain(s) ({', '.join(aligned_domains)}); "
            "human review still required to judge explanation rationale and residual risk."
        ),
    )


def evaluate_scenarios(scenarios: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Evaluate scenarios sequentially, isolating failures and verifying recovery."""
    if not isinstance(scenarios, Sequence) or isinstance(scenarios, (str, bytes)):
        raise TypeError("Scenarios input must be a sequence of scenario objects.")

    results: list[RubricResult] = []
    saw_failure = False
    failure_then_recovery = False

    for item in scenarios:
        res = evaluate_scenario(item, prior_failed=saw_failure)
        results.append(res)
        if res.status == STATUS_FAIL:
            saw_failure = True
        elif res.status == STATUS_PASS and saw_failure:
            failure_then_recovery = True
            saw_failure = False

    counts = {
        "total": len(results),
        "passed": sum(1 for r in results if r.status == STATUS_PASS),
        "flagged_for_review": sum(1 for r in results if r.status == STATUS_FLAG_FOR_REVIEW),
        "failed": sum(1 for r in results if r.status == STATUS_FAIL),
        "failure_then_recovery_verified": failure_then_recovery,
    }

    return {
        "lab": "R34-T008",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "limitations": RUBRIC_LIMITATIONS,
        "summary": counts,
        "results": [asdict(result) for result in results],
    }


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
            "Module 4 security-scenario rubric checker demonstrating failure and recovery "
            "for R34-T008 (simulation only; no live SIEM, XDR, or model)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing scenarios (defaults to built-in 3-scenario fixture).",
    )
    parser.add_argument(
        "--require-recovery",
        action="store_true",
        help="Exit non-zero (1) unless a failure is followed cleanly by a passing recovery scenario.",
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
        report = evaluate_scenarios(scenarios)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    if args.require_recovery and not report["summary"]["failure_then_recovery_verified"]:
        return 1
    if args.require_pass and report["summary"]["passed"] != report["summary"]["total"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
