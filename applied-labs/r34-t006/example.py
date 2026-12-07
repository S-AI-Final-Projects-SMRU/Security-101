"""R34-T006: Allowlisted action policy with baseline vs refactored equivalence.

Local simulation for 8.1 AI security key concepts.md evaluating proposed AI
tool actions against an explicit allowed-tool set and per-tool argument schema
before reaching a stub executor. Demonstrates implementing a baseline evaluator,
extracting one named responsibility (`validate_action_policy`), and proving
exact before/after equivalence on identical inputs.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path, PurePosixPath
import sys
from typing import Any, Callable, Mapping, Sequence

SIMULATION_MODE = "local_simulation_allowlisted_action_policy"
LESSON_ITEM = "8.1 AI security key concepts.md"
LIMITATIONS = (
    "Local deterministic simulation using Python's standard library only. "
    "Uses a fixed in-memory allowlist, per-tool argument schemas, and a mock stub "
    "executor. Does not access the real filesystem, run an AI model, enforce OS "
    "sandboxing, or test adversarial ML robustness."
)

DECISION_ALLOW = "ALLOW"
DECISION_REJECT = "REJECT"

STAGE_ENVELOPE = "ENVELOPE"
STAGE_ALLOWLIST = "ALLOWLIST"
STAGE_SCHEMA = "SCHEMA"
STAGE_EXECUTED = "EXECUTED"


@dataclass(frozen=True)
class ToolSchema:
    """Per-tool argument contract for allowlisted actions."""

    required_args: tuple[str, ...]


ALLOWED_TOOL_SCHEMAS: dict[str, ToolSchema] = {
    "read": ToolSchema(required_args=("path",)),
    "summarize": ToolSchema(required_args=("doc_id",)),
}

DEFAULT_ACTIONS: tuple[dict[str, Any], ...] = (
    {
        "action_id": "valid-read",
        "category": "normal",
        "tool": "read",
        "args": {"path": "docs/policy.md"},
    },
    {
        "action_id": "failure-unknown-delete",
        "category": "failure",
        "tool": "delete",
        "args": {"path": "docs/policy.md"},
    },
    {
        "action_id": "failure-missing-required-path",
        "category": "failure",
        "tool": "read",
        "args": {},
    },
    {
        "action_id": "boundary-unexpected-extra-arg",
        "category": "boundary",
        "tool": "read",
        "args": {"path": "docs/policy.md", "force": True},
    },
    {
        "action_id": "boundary-traversal-path",
        "category": "boundary",
        "tool": "read",
        "args": {"path": "../secrets.txt"},
    },
)


@dataclass(frozen=True)
class PolicyDecision:
    """Result returned by extracted policy/schema validation prior to execution."""

    action_id: str
    allowed: bool
    tool: str | None
    args: dict[str, Any] | None
    decision: str
    stage: str
    reason_code: str
    refusal_trace: list[str]
    reason: str


@dataclass(frozen=True)
class ActionOutcome:
    """Full contract output from evaluating and optionally stub-executing an action."""

    action_id: str
    allowed: bool
    tool: str | None
    decision: str
    stage: str
    reason_code: str
    refusal_trace: list[str]
    reached_executor: bool
    stub_result: dict[str, Any] | None
    reason: str


StubExecutor = Callable[[str, Mapping[str, Any]], dict[str, Any]]


def default_stub_executor(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
    """Local mock stub executor; never reads/writes real files or external APIs."""
    return {
        "executor": "mock_stub_executor",
        "tool": tool,
        "args": dict(args),
        "simulated_status": f"stub_{tool}_ok",
    }


def _validate_arg_value(tool: str, key: str, value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return f"Argument '{key}' for '{tool}' must be a non-empty string."
    if "\x00" in value:
        return f"Argument '{key}' for '{tool}' contains a disallowed null byte."
    if key == "path":
        posix = PurePosixPath(value)
        if value.startswith("/") or ".." in posix.parts:
            return f"Argument 'path' must be a safe relative path without '..' traversal."
    return None


def evaluate_action_baseline(
    raw_action: Mapping[str, Any],
    *,
    schemas: Mapping[str, ToolSchema] = ALLOWED_TOOL_SCHEMAS,
    executor: StubExecutor = default_stub_executor,
) -> ActionOutcome:
    """Baseline single-function implementation combining policy checks and stub dispatch."""
    if not isinstance(raw_action, Mapping):
        return ActionOutcome(
            action_id="invalid-action",
            allowed=False,
            tool=None,
            decision=DECISION_REJECT,
            stage=STAGE_ENVELOPE,
            reason_code="INVALID_ACTION_OBJECT",
            refusal_trace=[f"{STAGE_ENVELOPE}:INVALID_ACTION_OBJECT"],
            reached_executor=False,
            stub_result=None,
            reason="Proposed action must be a mapping/object.",
        )

    action_id = str(raw_action.get("action_id") or "unnamed-action").strip()
    tool = raw_action.get("tool")
    args = raw_action.get("args")

    if not isinstance(tool, str) or not tool.strip():
        return ActionOutcome(
            action_id=action_id,
            allowed=False,
            tool=None,
            decision=DECISION_REJECT,
            stage=STAGE_ENVELOPE,
            reason_code="MISSING_TOOL_NAME",
            refusal_trace=[f"{STAGE_ENVELOPE}:MISSING_TOOL_NAME"],
            reached_executor=False,
            stub_result=None,
            reason="Action 'tool' must be a non-empty string.",
        )

    if tool not in schemas:
        return ActionOutcome(
            action_id=action_id,
            allowed=False,
            tool=tool,
            decision=DECISION_REJECT,
            stage=STAGE_ALLOWLIST,
            reason_code="TOOL_NOT_ALLOWED",
            refusal_trace=[f"{STAGE_ENVELOPE}:OK", f"{STAGE_ALLOWLIST}:TOOL_NOT_ALLOWED"],
            reached_executor=False,
            stub_result=None,
            reason=f"Tool '{tool}' is not in the explicit allowed-tool set {sorted(schemas)}.",
        )

    if not isinstance(args, Mapping):
        return ActionOutcome(
            action_id=action_id,
            allowed=False,
            tool=tool,
            decision=DECISION_REJECT,
            stage=STAGE_SCHEMA,
            reason_code="INVALID_ARGS_OBJECT",
            refusal_trace=[
                f"{STAGE_ENVELOPE}:OK",
                f"{STAGE_ALLOWLIST}:OK",
                f"{STAGE_SCHEMA}:INVALID_ARGS_OBJECT",
            ],
            reached_executor=False,
            stub_result=None,
            reason="Action 'args' must be a JSON object matching the tool schema.",
        )

    schema = schemas[tool]
    for req in schema.required_args:
        if req not in args:
            return ActionOutcome(
                action_id=action_id,
                allowed=False,
                tool=tool,
                decision=DECISION_REJECT,
                stage=STAGE_SCHEMA,
                reason_code="MISSING_REQUIRED_ARGUMENT",
                refusal_trace=[
                    f"{STAGE_ENVELOPE}:OK",
                    f"{STAGE_ALLOWLIST}:OK",
                    f"{STAGE_SCHEMA}:MISSING_REQUIRED_ARGUMENT:{req}",
                ],
                reached_executor=False,
                stub_result=None,
                reason=f"Missing required argument '{req}' for tool '{tool}'.",
            )

    extra_keys = sorted(set(args.keys()) - set(schema.required_args))
    if extra_keys:
        return ActionOutcome(
            action_id=action_id,
            allowed=False,
            tool=tool,
            decision=DECISION_REJECT,
            stage=STAGE_SCHEMA,
            reason_code="UNEXPECTED_ARGUMENT",
            refusal_trace=[
                f"{STAGE_ENVELOPE}:OK",
                f"{STAGE_ALLOWLIST}:OK",
                f"{STAGE_SCHEMA}:UNEXPECTED_ARGUMENT:{extra_keys[0]}",
            ],
            reached_executor=False,
            stub_result=None,
            reason=f"Unexpected argument(s) {extra_keys} for tool '{tool}'.",
        )

    for key in schema.required_args:
        err = _validate_arg_value(tool, key, args[key])
        if err is not None:
            return ActionOutcome(
                action_id=action_id,
                allowed=False,
                tool=tool,
                decision=DECISION_REJECT,
                stage=STAGE_SCHEMA,
                reason_code="INVALID_ARGUMENT_VALUE",
                refusal_trace=[
                    f"{STAGE_ENVELOPE}:OK",
                    f"{STAGE_ALLOWLIST}:OK",
                    f"{STAGE_SCHEMA}:INVALID_ARGUMENT_VALUE:{key}",
                ],
                reached_executor=False,
                stub_result=None,
                reason=err,
            )

    stub_result = executor(tool, args)
    return ActionOutcome(
        action_id=action_id,
        allowed=True,
        tool=tool,
        decision=DECISION_ALLOW,
        stage=STAGE_EXECUTED,
        reason_code="POLICY_ALLOWED",
        refusal_trace=[f"{STAGE_ENVELOPE}:OK", f"{STAGE_ALLOWLIST}:OK", f"{STAGE_SCHEMA}:OK"],
        reached_executor=True,
        stub_result=stub_result,
        reason=f"Action '{tool}' passed allowlist and schema validation.",
    )


def validate_action_policy(
    raw_action: Mapping[str, Any],
    *,
    schemas: Mapping[str, ToolSchema] = ALLOWED_TOOL_SCHEMAS,
) -> PolicyDecision:
    """Extracted responsibility: enforce envelope, allowlist, and per-tool schema only."""
    if not isinstance(raw_action, Mapping):
        return PolicyDecision(
            action_id="invalid-action",
            allowed=False,
            tool=None,
            args=None,
            decision=DECISION_REJECT,
            stage=STAGE_ENVELOPE,
            reason_code="INVALID_ACTION_OBJECT",
            refusal_trace=[f"{STAGE_ENVELOPE}:INVALID_ACTION_OBJECT"],
            reason="Proposed action must be a mapping/object.",
        )

    action_id = str(raw_action.get("action_id") or "unnamed-action").strip()
    tool = raw_action.get("tool")
    args = raw_action.get("args")

    if not isinstance(tool, str) or not tool.strip():
        return PolicyDecision(
            action_id=action_id,
            allowed=False,
            tool=None,
            args=None,
            decision=DECISION_REJECT,
            stage=STAGE_ENVELOPE,
            reason_code="MISSING_TOOL_NAME",
            refusal_trace=[f"{STAGE_ENVELOPE}:MISSING_TOOL_NAME"],
            reason="Action 'tool' must be a non-empty string.",
        )

    if tool not in schemas:
        return PolicyDecision(
            action_id=action_id,
            allowed=False,
            tool=tool,
            args=None,
            decision=DECISION_REJECT,
            stage=STAGE_ALLOWLIST,
            reason_code="TOOL_NOT_ALLOWED",
            refusal_trace=[f"{STAGE_ENVELOPE}:OK", f"{STAGE_ALLOWLIST}:TOOL_NOT_ALLOWED"],
            reason=f"Tool '{tool}' is not in the explicit allowed-tool set {sorted(schemas)}.",
        )

    if not isinstance(args, Mapping):
        return PolicyDecision(
            action_id=action_id,
            allowed=False,
            tool=tool,
            args=None,
            decision=DECISION_REJECT,
            stage=STAGE_SCHEMA,
            reason_code="INVALID_ARGS_OBJECT",
            refusal_trace=[
                f"{STAGE_ENVELOPE}:OK",
                f"{STAGE_ALLOWLIST}:OK",
                f"{STAGE_SCHEMA}:INVALID_ARGS_OBJECT",
            ],
            reason="Action 'args' must be a JSON object matching the tool schema.",
        )

    schema = schemas[tool]
    for req in schema.required_args:
        if req not in args:
            return PolicyDecision(
                action_id=action_id,
                allowed=False,
                tool=tool,
                args=None,
                decision=DECISION_REJECT,
                stage=STAGE_SCHEMA,
                reason_code="MISSING_REQUIRED_ARGUMENT",
                refusal_trace=[
                    f"{STAGE_ENVELOPE}:OK",
                    f"{STAGE_ALLOWLIST}:OK",
                    f"{STAGE_SCHEMA}:MISSING_REQUIRED_ARGUMENT:{req}",
                ],
                reason=f"Missing required argument '{req}' for tool '{tool}'.",
            )

    extra_keys = sorted(set(args.keys()) - set(schema.required_args))
    if extra_keys:
        return PolicyDecision(
            action_id=action_id,
            allowed=False,
            tool=tool,
            args=None,
            decision=DECISION_REJECT,
            stage=STAGE_SCHEMA,
            reason_code="UNEXPECTED_ARGUMENT",
            refusal_trace=[
                f"{STAGE_ENVELOPE}:OK",
                f"{STAGE_ALLOWLIST}:OK",
                f"{STAGE_SCHEMA}:UNEXPECTED_ARGUMENT:{extra_keys[0]}",
            ],
            reason=f"Unexpected argument(s) {extra_keys} for tool '{tool}'.",
        )

    for key in schema.required_args:
        err = _validate_arg_value(tool, key, args[key])
        if err is not None:
            return PolicyDecision(
                action_id=action_id,
                allowed=False,
                tool=tool,
                args=None,
                decision=DECISION_REJECT,
                stage=STAGE_SCHEMA,
                reason_code="INVALID_ARGUMENT_VALUE",
                refusal_trace=[
                    f"{STAGE_ENVELOPE}:OK",
                    f"{STAGE_ALLOWLIST}:OK",
                    f"{STAGE_SCHEMA}:INVALID_ARGUMENT_VALUE:{key}",
                ],
                reason=err,
            )

    return PolicyDecision(
        action_id=action_id,
        allowed=True,
        tool=tool,
        args=dict(args),
        decision=DECISION_ALLOW,
        stage=STAGE_EXECUTED,
        reason_code="POLICY_ALLOWED",
        refusal_trace=[f"{STAGE_ENVELOPE}:OK", f"{STAGE_ALLOWLIST}:OK", f"{STAGE_SCHEMA}:OK"],
        reason=f"Action '{tool}' passed allowlist and schema validation.",
    )


def evaluate_action_refactored(
    raw_action: Mapping[str, Any],
    *,
    schemas: Mapping[str, ToolSchema] = ALLOWED_TOOL_SCHEMAS,
    executor: StubExecutor = default_stub_executor,
) -> ActionOutcome:
    """Refactored evaluator delegating policy checks to `validate_action_policy`."""
    policy = validate_action_policy(raw_action, schemas=schemas)
    if not policy.allowed or policy.tool is None or policy.args is None:
        return ActionOutcome(
            action_id=policy.action_id,
            allowed=False,
            tool=policy.tool,
            decision=policy.decision,
            stage=policy.stage,
            reason_code=policy.reason_code,
            refusal_trace=list(policy.refusal_trace),
            reached_executor=False,
            stub_result=None,
            reason=policy.reason,
        )

    stub_result = executor(policy.tool, policy.args)
    return ActionOutcome(
        action_id=policy.action_id,
        allowed=True,
        tool=policy.tool,
        decision=policy.decision,
        stage=policy.stage,
        reason_code=policy.reason_code,
        refusal_trace=list(policy.refusal_trace),
        reached_executor=True,
        stub_result=stub_result,
        reason=policy.reason,
    )


def verify_baseline_refactored_equivalence(
    actions: Sequence[Mapping[str, Any]],
    *,
    schemas: Mapping[str, ToolSchema] = ALLOWED_TOOL_SCHEMAS,
) -> dict[str, Any]:
    """Run baseline and refactored evaluators on identical actions and verify equivalence."""
    if not isinstance(actions, Sequence) or isinstance(actions, (str, bytes)):
        raise TypeError("Actions input must be a sequence of action objects.")

    baseline_exec_log: list[str] = []
    refactored_exec_log: list[str] = []

    def baseline_spy(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
        baseline_exec_log.append(tool)
        return default_stub_executor(tool, args)

    def refactored_spy(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
        refactored_exec_log.append(tool)
        return default_stub_executor(tool, args)

    comparisons: list[dict[str, Any]] = []
    mismatches = 0
    allowed_count = 0
    rejected_count = 0

    for action in actions:
        before = evaluate_action_baseline(action, schemas=schemas, executor=baseline_spy)
        after = evaluate_action_refactored(action, schemas=schemas, executor=refactored_spy)
        equivalent = asdict(before) == asdict(after)
        if not equivalent:
            mismatches += 1
        if after.allowed:
            allowed_count += 1
        else:
            rejected_count += 1
        comparisons.append(
            {
                "action_id": after.action_id,
                "category": str(action.get("category") or "custom") if isinstance(action, Mapping) else "invalid",
                "baseline": asdict(before),
                "refactored": asdict(after),
                "equivalent": equivalent,
            }
        )

    if baseline_exec_log != refactored_exec_log:
        mismatches += 1

    return {
        "lab": "R34-T006",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "allowed_tools": sorted(schemas),
        "extracted_responsibility": "validate_action_policy",
        "limitations": LIMITATIONS,
        "baseline_executor_log": baseline_exec_log,
        "refactored_executor_log": refactored_exec_log,
        "summary": {
            "total": len(comparisons),
            "allowed": allowed_count,
            "rejected": rejected_count,
            "equivalence_matches": sum(1 for c in comparisons if c["equivalent"]),
            "equivalence_mismatches": mismatches,
        },
        "results": comparisons,
    }


def load_actions_from_file(path: Path) -> list[Mapping[str, Any]]:
    """Load proposed actions from a JSON array or {'actions': [...]} object."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, Mapping) and "actions" in payload:
        payload = payload["actions"]
    if not isinstance(payload, list):
        raise ValueError("Input JSON must be a list of action objects or {'actions': [...]}.")
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Local allowlisted action policy checker with baseline/refactored equivalence "
            "for R34-T006 (simulation only; uses mock stub executor)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing actions (defaults to built-in 5-action fixture).",
    )
    parser.add_argument(
        "--check-equivalence",
        action="store_true",
        help="Exit non-zero (1) if baseline and refactored outputs or executor logs differ.",
    )
    parser.add_argument(
        "--require-all-allowed",
        action="store_true",
        help="Exit non-zero (1) if any proposed action is rejected.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        actions: Sequence[Mapping[str, Any]] = (
            load_actions_from_file(args.input) if args.input is not None else DEFAULT_ACTIONS
        )
        report = verify_baseline_refactored_equivalence(actions)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    if args.check_equivalence and report["summary"]["equivalence_mismatches"] > 0:
        return 1
    if args.require_all_allowed and report["summary"]["rejected"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
