"""R34-T002: Local explicit access-policy matrix evaluator for 2.3 IAM capabilities.

Simulates authorization decision evaluation over a small local role/action/resource
policy matrix using Python's standard library only. Enforces default deny,
explicit deny overriding matching allow, unknown-role rejection, and fail-closed
handling of invalid requests. No external IAM service, directory, or model is used.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"

EFFECT_ALLOW = "allow"
EFFECT_DENY = "deny"
VALID_EFFECTS: frozenset[str] = frozenset({EFFECT_ALLOW, EFFECT_DENY})
VALID_DECISIONS: frozenset[str] = frozenset({DECISION_ALLOW, DECISION_DENY})

REASON_EXPLICIT_ALLOW = "EXPLICIT_ALLOW"
REASON_EXPLICIT_DENY = "EXPLICIT_DENY"
REASON_EXPLICIT_DENY_OVERRIDES_ALLOW = "EXPLICIT_DENY_OVERRIDES_ALLOW"
REASON_DEFAULT_DENY = "DEFAULT_DENY"
REASON_UNKNOWN_ROLE_DENIED = "UNKNOWN_ROLE_DENIED"
REASON_INVALID_REQUEST = "INVALID_REQUEST"

SIMULATION_MODE = "local_simulation_policy_matrix"
POLICY_LIMITATIONS = (
    "Local deterministic simulation only: evaluates exact case-sensitive string "
    "matching over a static role/action/resource matrix using Python's standard "
    "library. Does not perform authentication (MFA, SSO, biometrics), directory "
    "lookup, group inheritance, wildcard matching, adaptive context, PAM, or real "
    "cloud IAM API calls."
)

DEFAULT_POLICY_MATRIX: tuple[dict[str, str], ...] = (
    {
        "rule_id": "allow-reader-read-public",
        "role": "reader",
        "action": "read",
        "resource": "public",
        "effect": EFFECT_ALLOW,
    },
    {
        "rule_id": "allow-editor-read-public",
        "role": "editor",
        "action": "read",
        "resource": "public",
        "effect": EFFECT_ALLOW,
    },
    {
        "rule_id": "allow-editor-write-public",
        "role": "editor",
        "action": "write",
        "resource": "public",
        "effect": EFFECT_ALLOW,
    },
    {
        "rule_id": "allow-editor-read-restricted",
        "role": "editor",
        "action": "read",
        "resource": "restricted",
        "effect": EFFECT_ALLOW,
    },
    {
        "rule_id": "deny-editor-read-restricted",
        "role": "editor",
        "action": "read",
        "resource": "restricted",
        "effect": EFFECT_DENY,
    },
)

DEFAULT_REQUESTS: tuple[dict[str, str], ...] = (
    {
        "case_id": "valid-reader-read-public",
        "category": "valid",
        "role": "reader",
        "action": "read",
        "resource": "public",
        "expected_decision": DECISION_ALLOW,
    },
    {
        "case_id": "boundary-reader-write-public",
        "category": "boundary",
        "role": "reader",
        "action": "write",
        "resource": "public",
        "expected_decision": DECISION_DENY,
    },
    {
        "case_id": "boundary-explicit-deny-overrides-allow",
        "category": "boundary",
        "role": "editor",
        "action": "read",
        "resource": "restricted",
        "expected_decision": DECISION_DENY,
    },
    {
        "case_id": "invalid-unknown-role",
        "category": "invalid",
        "role": "guest",
        "action": "read",
        "resource": "public",
        "expected_decision": DECISION_DENY,
    },
    {
        "case_id": "invalid-empty-role",
        "category": "invalid",
        "role": "",
        "action": "read",
        "resource": "public",
        "expected_decision": DECISION_DENY,
    },
)


@dataclass(frozen=True)
class PolicyRule:
    """Immutable entry in the local role/action/resource policy matrix."""

    rule_id: str
    role: str
    action: str
    resource: str
    effect: str


@dataclass(frozen=True)
class PolicyDecision:
    """Structured authorization decision for a single access request."""

    case_id: str
    category: str
    role: Any
    action: Any
    resource: Any
    decision: str
    allowed: bool
    reason_code: str
    matched_allow_rules: list[str]
    matched_deny_rules: list[str]
    boundary_explanation: str
    expected_decision: str | None = None
    matches_expected: bool | None = None


def _require_clean_token(value: Any, field_name: str, *, context: str) -> str:
    """Validate a strict non-empty string token without surrounding whitespace."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(
            f"{context}: '{field_name}' must be a non-empty string without leading/trailing whitespace."
        )
    return value


def _check_request_field(value: Any, field_name: str) -> str | None:
    """Return a concise validation error string for malformed request fields, or None."""
    if not isinstance(value, str):
        return f"{field_name} (must be a string)"
    if value == "":
        return f"{field_name} (empty)"
    if value != value.strip():
        return f"{field_name} (leading/trailing or whitespace-only)"
    return None


def validate_policy_matrix(
    raw_rules: Sequence[PolicyRule | Mapping[str, Any]],
) -> tuple[PolicyRule, ...]:
    """Normalize and validate all rules in the role/action/resource policy matrix."""
    if not isinstance(raw_rules, Sequence) or isinstance(raw_rules, (str, bytes)):
        raise TypeError("Policy matrix must be a sequence of rule objects.")

    validated: list[PolicyRule] = []
    seen_ids: set[str] = set()
    for index, entry in enumerate(raw_rules):
        context = f"Policy rule #{index}"
        if isinstance(entry, PolicyRule):
            rule = entry
        elif isinstance(entry, Mapping):
            rule = PolicyRule(
                rule_id=_require_clean_token(entry.get("rule_id"), "rule_id", context=context),
                role=_require_clean_token(entry.get("role"), "role", context=context),
                action=_require_clean_token(entry.get("action"), "action", context=context),
                resource=_require_clean_token(entry.get("resource"), "resource", context=context),
                effect=_require_clean_token(entry.get("effect"), "effect", context=context),
            )
        else:
            raise TypeError(f"{context}: rule entry must be a mapping or PolicyRule.")

        if rule.effect not in VALID_EFFECTS:
            raise ValueError(
                f"{context} ({rule.rule_id}): effect must be 'allow' or 'deny', got {rule.effect!r}."
            )
        if rule.rule_id in seen_ids:
            raise ValueError(f"{context}: duplicate rule_id {rule.rule_id!r}.")
        seen_ids.add(rule.rule_id)
        validated.append(rule)

    return tuple(validated)


def _extract_expected_decision(raw_request: Mapping[str, Any]) -> str | None:
    """Validate optional expected_decision field in a request fixture."""
    if "expected_decision" not in raw_request or raw_request["expected_decision"] is None:
        return None
    expected = raw_request["expected_decision"]
    if not isinstance(expected, str) or expected not in VALID_DECISIONS:
        raise ValueError(
            f"expected_decision must be 'ALLOW' or 'DENY', got {expected!r}."
        )
    return expected


def _build_decision(
    *,
    case_id: str,
    category: str,
    role: Any,
    action: Any,
    resource: Any,
    decision: str,
    reason_code: str,
    matched_allow_rules: list[str],
    matched_deny_rules: list[str],
    boundary_explanation: str,
    expected_decision: str | None,
) -> PolicyDecision:
    matches_expected = (decision == expected_decision) if expected_decision is not None else None
    return PolicyDecision(
        case_id=case_id,
        category=category,
        role=role,
        action=action,
        resource=resource,
        decision=decision,
        allowed=(decision == DECISION_ALLOW),
        reason_code=reason_code,
        matched_allow_rules=matched_allow_rules,
        matched_deny_rules=matched_deny_rules,
        boundary_explanation=boundary_explanation,
        expected_decision=expected_decision,
        matches_expected=matches_expected,
    )


def evaluate_request(
    raw_request: Mapping[str, Any],
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]] = DEFAULT_POLICY_MATRIX,
) -> PolicyDecision:
    """Evaluate one access request against the policy matrix (default deny, deny overrides allow)."""
    if not isinstance(raw_request, Mapping):
        raise TypeError("Access request entry must be a mapping/object.")

    rules = validate_policy_matrix(policy_rules)
    known_roles = sorted({rule.role for rule in rules})

    case_id = str(raw_request.get("case_id") or "unnamed-case").strip()
    category = str(raw_request.get("category") or "unspecified").strip()
    expected_decision = _extract_expected_decision(raw_request)

    role = raw_request.get("role")
    action = raw_request.get("action")
    resource = raw_request.get("resource")

    field_errors = [
        err
        for err in (
            _check_request_field(role, "role"),
            _check_request_field(action, "action"),
            _check_request_field(resource, "resource"),
        )
        if err is not None
    ]
    if field_errors:
        return _build_decision(
            case_id=case_id,
            category=category,
            role=role,
            action=action,
            resource=resource,
            decision=DECISION_DENY,
            reason_code=REASON_INVALID_REQUEST,
            matched_allow_rules=[],
            matched_deny_rules=[],
            boundary_explanation=(
                "Fail-closed DENY on malformed request: invalid field(s) "
                f"[{', '.join(field_errors)}]. Policy evaluation requires clean non-empty strings."
            ),
            expected_decision=expected_decision,
        )

    assert isinstance(role, str) and isinstance(action, str) and isinstance(resource, str)

    if role not in known_roles:
        return _build_decision(
            case_id=case_id,
            category=category,
            role=role,
            action=action,
            resource=resource,
            decision=DECISION_DENY,
            reason_code=REASON_UNKNOWN_ROLE_DENIED,
            matched_allow_rules=[],
            matched_deny_rules=[],
            boundary_explanation=(
                f"Fail-closed DENY: role {role!r} is not defined in known matrix roles "
                f"{known_roles}, so access to ({action!r}, {resource!r}) is denied."
            ),
            expected_decision=expected_decision,
        )

    matched_allows = [
        rule.rule_id
        for rule in rules
        if rule.effect == EFFECT_ALLOW
        and rule.role == role
        and rule.action == action
        and rule.resource == resource
    ]
    matched_denies = [
        rule.rule_id
        for rule in rules
        if rule.effect == EFFECT_DENY
        and rule.role == role
        and rule.action == action
        and rule.resource == resource
    ]

    if matched_denies and matched_allows:
        return _build_decision(
            case_id=case_id,
            category=category,
            role=role,
            action=action,
            resource=resource,
            decision=DECISION_DENY,
            reason_code=REASON_EXPLICIT_DENY_OVERRIDES_ALLOW,
            matched_allow_rules=matched_allows,
            matched_deny_rules=matched_denies,
            boundary_explanation=(
                f"Conflict boundary -> DENY: request ({role!r}, {action!r}, {resource!r}) "
                f"matched allow rule(s) {matched_allows} AND explicit deny rule(s) "
                f"{matched_denies}; explicit deny overrides matching allow."
            ),
            expected_decision=expected_decision,
        )

    if matched_denies:
        return _build_decision(
            case_id=case_id,
            category=category,
            role=role,
            action=action,
            resource=resource,
            decision=DECISION_DENY,
            reason_code=REASON_EXPLICIT_DENY,
            matched_allow_rules=[],
            matched_deny_rules=matched_denies,
            boundary_explanation=(
                f"Explicit DENY: request ({role!r}, {action!r}, {resource!r}) matched "
                f"explicit deny rule(s) {matched_denies} with no matching allow."
            ),
            expected_decision=expected_decision,
        )

    if matched_allows:
        return _build_decision(
            case_id=case_id,
            category=category,
            role=role,
            action=action,
            resource=resource,
            decision=DECISION_ALLOW,
            reason_code=REASON_EXPLICIT_ALLOW,
            matched_allow_rules=matched_allows,
            matched_deny_rules=[],
            boundary_explanation=(
                f"Valid boundary -> ALLOW: request ({role!r}, {action!r}, {resource!r}) "
                f"matched allow rule(s) {matched_allows} and 0 deny rules."
            ),
            expected_decision=expected_decision,
        )

    return _build_decision(
        case_id=case_id,
        category=category,
        role=role,
        action=action,
        resource=resource,
        decision=DECISION_DENY,
        reason_code=REASON_DEFAULT_DENY,
        matched_allow_rules=[],
        matched_deny_rules=[],
        boundary_explanation=(
            f"Default-deny boundary -> DENY: role {role!r} is known in the matrix, "
            f"but no allow rule grants ({action!r}, {resource!r}); ungranted tuples fail closed."
        ),
        expected_decision=expected_decision,
    )


def evaluate_requests(
    requests: Sequence[Mapping[str, Any]],
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]] = DEFAULT_POLICY_MATRIX,
) -> dict[str, Any]:
    """Evaluate a sequence of access requests and return a structured report."""
    if not isinstance(requests, Sequence) or isinstance(requests, (str, bytes)):
        raise TypeError("Requests input must be a JSON array / sequence of objects.")

    validated_rules = validate_policy_matrix(policy_rules)
    decisions = [evaluate_request(item, validated_rules) for item in requests]

    by_category: dict[str, int] = {}
    by_reason_code: dict[str, int] = {}
    for item in decisions:
        by_category[item.category] = by_category.get(item.category, 0) + 1
        by_reason_code[item.reason_code] = by_reason_code.get(item.reason_code, 0) + 1

    checked = [item for item in decisions if item.matches_expected is not None]
    mismatches = [item for item in checked if item.matches_expected is False]

    return {
        "lab": "R34-T002",
        "lesson_item": "2.3 IAM capabilities.md",
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "limitations": POLICY_LIMITATIONS,
        "policy_summary": {
            "total_rules": len(validated_rules),
            "allow_rules": sum(1 for r in validated_rules if r.effect == EFFECT_ALLOW),
            "deny_rules": sum(1 for r in validated_rules if r.effect == EFFECT_DENY),
            "known_roles": sorted({r.role for r in validated_rules}),
        },
        "summary": {
            "total": len(decisions),
            "allowed": sum(1 for d in decisions if d.decision == DECISION_ALLOW),
            "denied": sum(1 for d in decisions if d.decision == DECISION_DENY),
            "expected_checked": len(checked),
            "expected_mismatches": len(mismatches),
            "by_category": by_category,
            "by_reason_code": by_reason_code,
        },
        "results": [asdict(item) for item in decisions],
    }


def load_input_file(
    path: Path,
) -> tuple[Sequence[Mapping[str, Any]], Sequence[Mapping[str, Any]]]:
    """Load requests (and optional policy_matrix) from a local JSON file."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload, DEFAULT_POLICY_MATRIX
    if isinstance(payload, Mapping) and "requests" in payload:
        requests = payload["requests"]
        if not isinstance(requests, list):
            raise ValueError("'requests' in input JSON must be a list of request objects.")
        policy_matrix = payload.get("policy_matrix", DEFAULT_POLICY_MATRIX)
        return requests, policy_matrix
    raise ValueError(
        "Input JSON must be a list of request objects or {'requests': [...], 'policy_matrix': [...]}."
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Local explicit access-policy matrix evaluator for 2.3 IAM capabilities "
            "(simulation only; no external IAM service or model)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing request objects or {'requests': [...], 'policy_matrix': [...]}.",
    )
    parser.add_argument(
        "--check-expected",
        action="store_true",
        help="Exit non-zero (1) if any request lacks expected_decision or differs from expected_decision.",
    )
    parser.add_argument(
        "--require-allow",
        action="store_true",
        help="Exit non-zero (1) if any evaluated request results in DENY.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            requests, policy_rules = load_input_file(args.input)
        else:
            requests, policy_rules = DEFAULT_REQUESTS, DEFAULT_POLICY_MATRIX
        report = evaluate_requests(requests, policy_rules)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))

    if args.check_expected:
        summary = report["summary"]
        if summary["expected_checked"] != summary["total"] or summary["expected_mismatches"] > 0:
            return 1

    if args.require_allow and report["summary"]["denied"] > 0:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
