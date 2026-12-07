"""R34-T005: Module 7 security-scenario rubric with an offline service adapter.

Extends 7.3 End of module quiz.md using three fictional Module 7 (Data security)
scenarios encoded as asset, threat, control, and residual_risk. Places threat-to-
control semantic alignment behind a callable interface and supplies a deterministic
local standard-library adapter. Simulation only; human review remains required.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable, Mapping, Sequence

REQUIRED_FIELDS: tuple[str, ...] = ("asset", "threat", "control", "residual_risk")

STATUS_PASS = "PASS"
STATUS_FLAG_FOR_REVIEW = "FLAG_FOR_REVIEW"
STATUS_FAIL = "FAIL"

SIMULATION_MODE = "local_simulation_offline_adapter_rubric"
LESSON_ITEM = "7.3 End of module quiz.md"

UNESTABLISHED_REAL_SERVICE_BEHAVIORS: tuple[str, ...] = (
    "Live network transport, TLS, authentication handshakes, timeouts, or rate limits of a remote grading/LLM or Purview/DLP API.",
    "Semantic comprehension of paraphrased, nuanced, or novel threat/control explanations outside the bounded local keyword table.",
    "Real policy enforcement or detection effectiveness in live cloud drives, email gateways, endpoints, or data retention stores.",
)

RUBRIC_LIMITATIONS = (
    "Deterministic local simulation using Python's standard library only. Checks required fields "
    "and invokes a pluggable alignment callable (defaulting to a local keyword-domain adapter). "
    "Human review remains required to judge explanation quality and residual-risk acceptability."
)


@dataclass(frozen=True)
class ConceptDomain:
    """Maps a Module 7 data-security concept to threat and control keyword sets."""

    lesson_topic: str
    threat_terms: tuple[str, ...]
    control_terms: tuple[str, ...]


LESSON_CONCEPT_DOMAINS: dict[str, ConceptDomain] = {
    "data_loss_prevention": ConceptDomain(
        lesson_topic="7.1 Data Loss Prevention (DLP) & 7.2 DLP tooling",
        threat_terms=(
            "unauthorized external sharing",
            "email exfiltration",
            "data leakage",
            "exfiltration",
            "sensitive data exposure",
        ),
        control_terms=(
            "dlp",
            "data loss prevention",
            "content inspection",
            "outbound sharing block",
            "sharing block policy",
        ),
    ),
    "data_classification": ConceptDomain(
        lesson_topic="7.1 Data classification",
        threat_terms=(
            "unclassified sensitive",
            "mislabeled restricted",
            "improperly labeled",
            "missing sensitivity label",
        ),
        control_terms=(
            "data classification",
            "sensitivity label",
            "sensitivity labeling",
            "classification policy",
        ),
    ),
    "data_lifecycle_retention": ConceptDomain(
        lesson_topic="7.1 Data lifecycle management & 7.2 Data retention tooling",
        threat_terms=(
            "beyond retention",
            "retention period",
            "stale personal data",
            "improper disposal",
            "compliance violation at disposal",
        ),
        control_terms=(
            "data retention",
            "retention policy",
            "lifecycle management",
            "secure deletion",
            "scheduled archival",
        ),
    ),
    "insider_risk": ConceptDomain(
        lesson_topic="7.2 Insider risk management tooling",
        threat_terms=(
            "departing insider",
            "bulk downloading",
            "insider threat",
            "malicious insider",
            "accidental data exposure",
        ),
        control_terms=(
            "insider risk management",
            "behavioral alerts",
            "user behavior monitoring",
            "audit trails",
            "least-privilege access",
        ),
    ),
    "endpoint_antivirus": ConceptDomain(
        lesson_topic="Unrelated endpoint hygiene control",
        threat_terms=(
            "kiosk malware",
            "virus infection",
        ),
        control_terms=(
            "antivirus",
            "signature updates",
            "kiosk screen lock",
        ),
    ),
}


DEFAULT_SCENARIOS: tuple[dict[str, str], ...] = (
    {
        "scenario_id": "m7-dlp-complete",
        "lesson_section": "7.1 Data Loss Prevention (DLP) & 7.2 DLP tooling",
        "asset": "Confidential HR payroll CSV exports stored in cloud drive",
        "threat": "Unauthorized external sharing or email exfiltration of confidential employee records",
        "control": (
            "Enforce DLP content inspection and outbound sharing block policy on "
            "confidential data in motion"
        ),
        "residual_risk": (
            "Password-protected archives or offline photos can bypass basic text inspection; "
            "human reviewer must verify compensating endpoint controls."
        ),
    },
    {
        "scenario_id": "m7-retention-unrelated-control",
        "lesson_section": "7.1 Data lifecycle management & 7.2 Data retention tooling",
        "asset": "Archived customer tax records past their legal retention schedule",
        "threat": (
            "Stale personal data kept beyond retention period causing compliance "
            "violation at disposal"
        ),
        "control": "Run weekly antivirus signature updates on lobby reception kiosk",
        "residual_risk": (
            "Over-retained records remain exposed because lobby antivirus updates do not "
            "enforce data retention or secure deletion."
        ),
    },
    {
        "scenario_id": "m7-insider-missing-asset",
        "lesson_section": "7.2 Insider risk management tooling & 7.1 Data security",
        "asset": "",
        "threat": "Departing insider bulk downloading restricted source records before offboarding",
        "control": (
            "Enable insider risk management behavioral alerts and least-privilege access "
            "audit trails"
        ),
        "residual_risk": (
            "Legitimate pre-exit file transfers can trigger false positives and require "
            "human analyst review."
        ),
    },
)


@dataclass(frozen=True)
class AdapterAlignmentResult:
    """Output returned by any threat-control alignment adapter callable."""

    adapter_name: str
    is_mock: bool
    matched_threat_domains: list[str]
    matched_control_domains: list[str]
    aligned_domains: list[str]


AlignmentAdapter = Callable[[str, str], AdapterAlignmentResult]


@dataclass(frozen=True)
class RubricResult:
    """Structured rubric verdict for one fictional Module 7 quiz scenario."""

    scenario_id: str
    lesson_section: str
    status: str
    missing_fields: list[str]
    matched_threat_domains: list[str]
    matched_control_domains: list[str]
    adapter_name: str
    adapter_is_mock: bool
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


def local_module7_alignment_adapter(threat_text: str, control_text: str) -> AdapterAlignmentResult:
    """Deterministic offline mock adapter replacing an external grading/LLM service.

    Satisfies the callable AlignmentAdapter interface using only local keyword-domain
    matching. Does not contact live APIs, inspect real tenant data, or judge semantics.
    """
    norm_threat = _normalize_text(threat_text)
    norm_control = _normalize_text(control_text)
    threat_domains = _match_domains(norm_threat, use_control_terms=False) if norm_threat else []
    control_domains = _match_domains(norm_control, use_control_terms=True) if norm_control else []
    aligned = sorted(set(threat_domains) & set(control_domains))
    return AdapterAlignmentResult(
        adapter_name="local_module7_keyword_adapter",
        is_mock=True,
        matched_threat_domains=threat_domains,
        matched_control_domains=control_domains,
        aligned_domains=aligned,
    )


def evaluate_scenario(
    raw_scenario: Mapping[str, Any],
    *,
    alignment_adapter: AlignmentAdapter = local_module7_alignment_adapter,
) -> RubricResult:
    """Evaluate one fictional scenario against the structural rubric and callable adapter."""
    if not isinstance(raw_scenario, Mapping):
        raise TypeError("Scenario entry must be a mapping/object.")
    if not callable(alignment_adapter):
        raise TypeError("alignment_adapter must be callable.")

    scenario_id = str(raw_scenario.get("scenario_id") or "unnamed-scenario").strip()
    lesson_section = str(raw_scenario.get("lesson_section") or LESSON_ITEM).strip()

    missing_fields = [
        field for field in REQUIRED_FIELDS if not _normalize_text(raw_scenario.get(field))
    ]
    threat_raw = raw_scenario.get("threat") if isinstance(raw_scenario.get("threat"), str) else ""
    control_raw = raw_scenario.get("control") if isinstance(raw_scenario.get("control"), str) else ""

    if missing_fields:
        missing_str = ", ".join(missing_fields)
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FAIL,
            missing_fields=missing_fields,
            matched_threat_domains=[],
            matched_control_domains=[],
            adapter_name="skipped_missing_required_fields",
            adapter_is_mock=True,
            human_review_required=True,
            rubric_reason=(
                f"Structural check failed: missing required field(s) [{missing_str}]. "
                "Adapter not relied upon for pass verdict until asset, threat, control, "
                "and residual_risk are present."
            ),
        )

    alignment = alignment_adapter(threat_raw, control_raw)
    if not isinstance(alignment, AdapterAlignmentResult):
        raise TypeError("alignment_adapter must return an AdapterAlignmentResult.")

    if not alignment.matched_threat_domains:
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FLAG_FOR_REVIEW,
            missing_fields=[],
            matched_threat_domains=[],
            matched_control_domains=list(alignment.matched_control_domains),
            adapter_name=alignment.adapter_name,
            adapter_is_mock=alignment.is_mock,
            human_review_required=True,
            rubric_reason=(
                "Flagged for review: threat phrasing falls outside the bounded local "
                "adapter domains; human reviewer must judge control relevance."
            ),
        )

    if not alignment.aligned_domains:
        control_desc = (
            ", ".join(alignment.matched_control_domains)
            if alignment.matched_control_domains
            else "no recognized domain"
        )
        threat_desc = ", ".join(alignment.matched_threat_domains)
        return RubricResult(
            scenario_id=scenario_id,
            lesson_section=lesson_section,
            status=STATUS_FLAG_FOR_REVIEW,
            missing_fields=[],
            matched_threat_domains=list(alignment.matched_threat_domains),
            matched_control_domains=list(alignment.matched_control_domains),
            adapter_name=alignment.adapter_name,
            adapter_is_mock=alignment.is_mock,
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
        matched_threat_domains=list(alignment.matched_threat_domains),
        matched_control_domains=list(alignment.matched_control_domains),
        adapter_name=alignment.adapter_name,
        adapter_is_mock=alignment.is_mock,
        human_review_required=True,
        rubric_reason=(
            f"Structural rubric passed for aligned domain(s) ({', '.join(alignment.aligned_domains)}); "
            "human review still required to judge explanation quality and residual risk."
        ),
    )


def evaluate_scenarios(
    scenarios: Sequence[Mapping[str, Any]],
    *,
    alignment_adapter: AlignmentAdapter = local_module7_alignment_adapter,
) -> dict[str, Any]:
    """Evaluate a sequence of scenarios using the supplied alignment adapter callable."""
    if not isinstance(scenarios, Sequence) or isinstance(scenarios, (str, bytes)):
        raise TypeError("Scenarios input must be a sequence of scenario objects.")

    results = [evaluate_scenario(item, alignment_adapter=alignment_adapter) for item in scenarios]
    counts = {
        "total": len(results),
        "passed": sum(1 for r in results if r.status == STATUS_PASS),
        "flagged_for_review": sum(1 for r in results if r.status == STATUS_FLAG_FOR_REVIEW),
        "failed": sum(1 for r in results if r.status == STATUS_FAIL),
    }

    return {
        "lab": "R34-T005",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "mock_adapter": {
            "interface": "AlignmentAdapter(threat_text: str, control_text: str) -> AdapterAlignmentResult",
            "default_implementation": "local_module7_alignment_adapter",
            "is_mock": True,
            "does_not_establish": list(UNESTABLISHED_REAL_SERVICE_BEHAVIORS),
        },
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
            "Local Module 7 rubric checker with offline callable service adapter "
            "(simulation only; no live API or model)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing scenarios (defaults to built-in 3-scenario fixture).",
    )
    parser.add_argument(
        "--require-pass",
        action="store_true",
        help="Exit non-zero (1) if any scenario does not receive status PASS.",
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
    if args.require_pass and report["summary"]["passed"] != report["summary"]["total"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
