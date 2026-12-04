"""R34-T001: Local structural rubric checker for Module 6 security scenarios.

Simulates an automated structural pre-check for extended Module 6 quiz answers
(asset, threat, control, and residual_risk). This is a deterministic local
simulation using Python's standard library only; it does not invoke an LLM,
cloud CSPM API, or live vulnerability scanner, and human review remains
required to judge explanation quality.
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

SIMULATION_MODE = "local_simulation_structural_rubric"
RUBRIC_LIMITATIONS = (
    "Local deterministic rubric checks required fields and Module 6 keyword-domain "
    "alignment only. Human review is required to judge explanation depth, accuracy, "
    "and residual-risk acceptability. No model, cloud API, or hardware tool is used."
)


@dataclass(frozen=True)
class ConceptDomain:
    """Maps a Module 6 security concept to representative threat/control terms."""

    lesson_topic: str
    threat_terms: tuple[str, ...]
    control_terms: tuple[str, ...]


LESSON_CONCEPT_DOMAINS: dict[str, ConceptDomain] = {
    "patching_vulnerability": ConceptDomain(
        lesson_topic="6.1 Patching & 6.2 Vulnerability management",
        threat_terms=(
            "unpatched",
            "known vulnerability",
            "cve",
            "outdated software",
            "firmware flaw",
            "known exploit",
        ),
        control_terms=(
            "patch",
            "patches",
            "patching",
            "security update",
            "security updates",
            "vulnerability scan",
            "vulnerability scanning",
            "vulnerability management",
            "cvss",
        ),
    ),
    "cloud_posture": ConceptDomain(
        lesson_topic="6.2 Cloud Security Posture Management (CSPM)",
        threat_terms=(
            "cloud misconfiguration",
            "misconfiguration",
            "public read",
            "insecure setting",
            "compliance violation",
            "storage bucket",
        ),
        control_terms=(
            "cspm",
            "configuration assessment",
            "policy enforcement",
            "cloud security posture",
            "remediate misconfiguration",
            "bucket policy",
            "cnapp",
        ),
    ),
    "container_runtime": ConceptDomain(
        lesson_topic="6.1 Container security & 6.2 CNAPP",
        threat_terms=(
            "container escape",
            "container",
            "privileged runtime",
            "container image",
            "orchestration",
            "kubernetes",
            "exposed secret",
        ),
        control_terms=(
            "container isolation",
            "container scanning",
            "image scan",
            "image scanning",
            "namespace",
            "namespaces",
            "cgroup",
            "cgroups",
            "rbac",
            "runtime isolation",
            "secrets management",
            "cnapp",
        ),
    ),
    "endpoint_hygiene": ConceptDomain(
        lesson_topic="6.1 Security hygiene",
        threat_terms=(
            "unattended workstation",
            "shoulder surfing",
            "phishing",
            "weak password",
            "malware infection",
        ),
        control_terms=(
            "screen-lock",
            "screen lock",
            "strong password",
            "mfa",
            "multi-factor authentication",
            "security awareness",
            "antivirus",
        ),
    ),
}

DEFAULT_SCENARIOS: tuple[dict[str, str], ...] = (
    {
        "scenario_id": "m6-patching-complete",
        "lesson_section": "6.1 Patching & 6.2 Vulnerability management",
        "asset": "Public-facing Linux web server hosting the student portal",
        "threat": "Remote exploitation of a known unpatched TLS library vulnerability",
        "control": (
            "Apply vendor OS security patches within SLA and verify remediation "
            "using vulnerability scanning"
        ),
        "residual_risk": (
            "Exposure remains between vulnerability disclosure and scheduled "
            "maintenance reboot; requires human review of compensating controls."
        ),
    },
    {
        "scenario_id": "m6-cspm-unrelated-control",
        "lesson_section": "6.2 Cloud Security Posture Management (CSPM)",
        "asset": "Cloud object storage bucket holding encrypted application backups",
        "threat": (
            "Cloud misconfiguration leaving storage bucket permissions open to "
            "public read access"
        ),
        "control": (
            "Enforce workstation screen-lock timeout after five minutes of "
            "user inactivity"
        ),
        "residual_risk": (
            "Publicly readable bucket settings remain exposed because workstation "
            "screen locking does not assess or enforce cloud posture."
        ),
    },
    {
        "scenario_id": "m6-container-missing-asset",
        "lesson_section": "6.1 Container security & 6.2 CNAPP",
        "asset": "",
        "threat": (
            "Container escape or lateral movement from an unisolated privileged "
            "container runtime"
        ),
        "control": (
            "Enforce container runtime isolation with namespaces, cgroups, RBAC, "
            "and image scanning"
        ),
        "residual_risk": (
            "Shared host kernel flaws still require continuous runtime monitoring "
            "and timely host patching."
        ),
    },
)


@dataclass(frozen=True)
class RubricResult:
    """Structured rubric evaluation for a single quiz scenario."""

    scenario_id: str
    lesson_section: str
    status: str
    missing_fields: list[str]
    matched_threat_domains: list[str]
    matched_control_domains: list[str]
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
    for domain_name, domain in LESSON_CONCEPT_DOMAINS.items():
        terms = domain.control_terms if use_control_terms else domain.threat_terms
        if any(_contains_term(normalized_text, term) for term in terms):
            matched.append(domain_name)
    return matched


def evaluate_scenario(raw_scenario: Mapping[str, Any]) -> RubricResult:
    """Evaluate one fictional scenario against the Module 6 structural rubric."""
    if not isinstance(raw_scenario, Mapping):
        raise TypeError("Scenario entry must be a mapping/object.")

    scenario_id = str(raw_scenario.get("scenario_id") or "unnamed-scenario").strip()
    lesson_section = str(raw_scenario.get("lesson_section") or "6.3 End of module quiz").strip()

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
            human_review_required=True,
            rubric_reason=(
                f"Structural check failed: missing required field(s) [{missing_str}]. "
                "Risk analysis requires identifying the asset, threat, control, and residual risk."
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
            human_review_required=True,
            rubric_reason=(
                "Flagged for review: threat phrasing falls outside the bounded local "
                "keyword rubric; human reviewer must verify control relevance."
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
            human_review_required=True,
            rubric_reason=(
                f"Flagged for review: stated control ({control_desc}) does not align "
                f"with named threat domain(s) ({threat_desc})."
            ),
        )

    return RubricResult(
        scenario_id=scenario_id,
        lesson_section=lesson_section,
        status=STATUS_PASS,
        missing_fields=[],
        matched_threat_domains=threat_domains,
        matched_control_domains=control_domains,
        human_review_required=True,
        rubric_reason=(
            f"Structural rubric passed for aligned domain(s) ({', '.join(aligned_domains)}); "
            "human review still required to judge explanation quality and residual risk."
        ),
    )


def evaluate_scenarios(scenarios: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Evaluate a sequence of scenarios and build a structured summary report."""
    if not isinstance(scenarios, Sequence) or isinstance(scenarios, (str, bytes)):
        raise TypeError("Scenarios input must be a JSON array / sequence of objects.")

    results = [evaluate_scenario(item) for item in scenarios]
    counts = {
        "total": len(results),
        "passed": sum(1 for r in results if r.status == STATUS_PASS),
        "flagged_for_review": sum(1 for r in results if r.status == STATUS_FLAG_FOR_REVIEW),
        "failed": sum(1 for r in results if r.status == STATUS_FAIL),
    }

    return {
        "lab": "R34-T001",
        "lesson_item": "6.3 End of module quiz.md",
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "limitations": RUBRIC_LIMITATIONS,
        "summary": counts,
        "results": [asdict(result) for result in results],
    }


def load_scenarios_from_file(path: Path) -> list[Mapping[str, Any]]:
    """Load scenarios from a JSON file containing a list or {'scenarios': [...]}."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, Mapping) and "scenarios" in payload:
        payload = payload["scenarios"]
    if not isinstance(payload, list):
        raise ValueError("Input JSON must be a list of scenario objects or {'scenarios': [...]}.")
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Local structural rubric checker for Module 6 fictional security scenarios "
            "(simulation only; no external API or model)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional path to a JSON file containing scenarios (defaults to built-in 3-scenario fixture).",
    )
    parser.add_argument(
        "--require-pass",
        action="store_true",
        help="Exit non-zero (1) if any evaluated scenario does not receive status PASS.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        scenarios: Sequence[Mapping[str, Any]] = (
            load_scenarios_from_file(args.input) if args.input is not None else DEFAULT_SCENARIOS
        )
        report = evaluate_scenarios(scenarios)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    if args.require_pass and report["summary"]["passed"] != report["summary"]["total"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
