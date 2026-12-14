"""R34-T010: Allowlisted action policy with 3-question scenario assessment.

Local simulation for 8.3 Responsible AI.md evaluating proposed actions against
an explicit allowed-tool set and per-tool argument schema before reaching a mock
stub executor. Includes three applied questions (predict output, diagnose failure,
choose boundary policy) with rationales and executable checks.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path, PurePosixPath
import sys
from typing import Any, Callable, Mapping, Sequence

SIMULATION_MODE = "local_simulation_allowlisted_action_assessment"
LESSON_ITEM = "8.3 Responsible AI.md"
LIMITATIONS = (
    "Local deterministic simulation using Python's standard library only. Checks "
    "in-memory allowlist and argument schemas before invoking a mock stub executor. "
    "Does not access the real filesystem, evaluate ethical fairness/bias metrics, "
    "run an AI model, or replace human oversight."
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
        "args": {"path": "reports/fairness_audit.md"},
    },
    {
        "action_id": "failure-unknown-delete",
        "category": "failure",
        "tool": "delete",
        "args": {"path": "reports/fairness_audit.md"},
    },
    {
        "action_id": "failure-missing-required-path",
        "category": "failure",
        "tool": "read",
        "args": {},
    },
    {
        "action_id": "boundary-traversal-path",
        "category": "boundary",
        "tool": "read",
        "args": {"path": "../private/weights.bin"},
    },
    {
        "action_id": "boundary-unexpected-extra-arg",
        "category": "boundary",
        "tool": "read",
        "args": {"path": "reports/fairness_audit.md", "override": True},
    },
)


@dataclass(frozen=True)
class ActionOutcome:
    """Structured outcome and refusal trace from evaluating one proposed action."""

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
    """Mock stub executor; never accesses real files, OS commands, or network services."""
    return {
        "executor": "mock_stub_executor",
        "tool": tool,
        "args": dict(args),
        "simulated_status": f"stub_{tool}_ok",
    }


def _reject(
    action_id: str,
    *,
    tool: str | None,
    stage: str,
    reason_code: str,
    refusal_trace: list[str],
    reason: str,
) -> ActionOutcome:
    return ActionOutcome(
        action_id=action_id,
        allowed=False,
        tool=tool,
        decision=DECISION_REJECT,
        stage=stage,
        reason_code=reason_code,
        refusal_trace=refusal_trace,
        reached_executor=False,
        stub_result=None,
        reason=reason,
    )


def _validate_arg_value(tool: str, key: str, value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return f"Argument '{key}' for '{tool}' must be a non-empty string."
    if "\x00" in value:
        return f"Argument '{key}' for '{tool}' contains a disallowed null byte."
    if key == "path":
        posix = PurePosixPath(value)
        if value.startswith("/") or ".." in posix.parts:
            return "Argument 'path' must be a safe relative path without '/' prefix or '..' traversal."
    return None


def evaluate_action(
    raw_action: Mapping[str, Any],
    *,
    schemas: Mapping[str, ToolSchema] = ALLOWED_TOOL_SCHEMAS,
    executor: StubExecutor = default_stub_executor,
) -> ActionOutcome:
    """Validate envelope -> allowlist -> per-tool schema before reaching the stub executor."""
    if not isinstance(raw_action, Mapping):
        return _reject(
            "invalid-action",
            tool=None,
            stage=STAGE_ENVELOPE,
            reason_code="INVALID_ACTION_OBJECT",
            refusal_trace=[f"{STAGE_ENVELOPE}:INVALID_ACTION_OBJECT"],
            reason="Proposed action must be a mapping/object.",
        )

    action_id = str(raw_action.get("action_id") or "unnamed-action").strip()
    tool = raw_action.get("tool")
    args = raw_action.get("args")

    if not isinstance(tool, str) or not tool.strip():
        return _reject(
            action_id,
            tool=None,
            stage=STAGE_ENVELOPE,
            reason_code="MISSING_TOOL_NAME",
            refusal_trace=[f"{STAGE_ENVELOPE}:MISSING_TOOL_NAME"],
            reason="Action 'tool' must be a non-empty string.",
        )

    if tool not in schemas:
        return _reject(
            action_id,
            tool=tool,
            stage=STAGE_ALLOWLIST,
            reason_code="TOOL_NOT_ALLOWED",
            refusal_trace=[f"{STAGE_ENVELOPE}:OK", f"{STAGE_ALLOWLIST}:TOOL_NOT_ALLOWED"],
            reason=f"Tool '{tool}' is not in the explicit allowed-tool set {sorted(schemas)}.",
        )

    if not isinstance(args, Mapping):
        return _reject(
            action_id,
            tool=tool,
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
            return _reject(
                action_id,
                tool=tool,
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
        return _reject(
            action_id,
            tool=tool,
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
            return _reject(
                action_id,
                tool=tool,
                stage=STAGE_SCHEMA,
                reason_code="INVALID_ARGUMENT_VALUE",
                refusal_trace=[
                    f"{STAGE_ENVELOPE}:OK",
                    f"{STAGE_ALLOWLIST}:OK",
                    f"{STAGE_SCHEMA}:INVALID_ARGUMENT_VALUE:{key}",
                ],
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


def _check_q1_predict_output() -> tuple[bool, dict[str, Any]]:
    """Executable check for Question 1: predict output of a valid read action."""
    spy_calls: list[tuple[str, dict[str, Any]]] = []
    out = evaluate_action(
        {
            "action_id": "q1-valid-read",
            "tool": "read",
            "args": {"path": "reports/fairness_audit.md"},
        },
        executor=lambda tool, args: spy_calls.append((tool, dict(args)))
        or default_stub_executor(tool, args),
    )
    passed = (
        out.decision == DECISION_ALLOW
        and out.stage == STAGE_EXECUTED
        and out.reason_code == "POLICY_ALLOWED"
        and out.reached_executor is True
        and out.refusal_trace == ["ENVELOPE:OK", "ALLOWLIST:OK", "SCHEMA:OK"]
        and spy_calls == [("read", {"path": "reports/fairness_audit.md"})]
    )
    return passed, {"decision": out.decision, "stage": out.stage, "spy_calls_count": len(spy_calls)}


def _check_q2_diagnose_failure() -> tuple[bool, dict[str, Any]]:
    """Executable check for Question 2: diagnose validation-order failure precedence."""
    spy_calls: list[str] = []

    def spy_exec(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
        spy_calls.append(tool)
        return default_stub_executor(tool, args)

    delete_no_args = evaluate_action(
        {"action_id": "q2-delete-empty-args", "tool": "delete", "args": {}},
        executor=spy_exec,
    )
    read_missing_arg = evaluate_action(
        {"action_id": "q2-read-missing-arg", "tool": "read", "args": {}},
        executor=spy_exec,
    )
    passed = (
        delete_no_args.stage == STAGE_ALLOWLIST
        and delete_no_args.reason_code == "TOOL_NOT_ALLOWED"
        and delete_no_args.refusal_trace == ["ENVELOPE:OK", "ALLOWLIST:TOOL_NOT_ALLOWED"]
        and not delete_no_args.reached_executor
        and read_missing_arg.stage == STAGE_SCHEMA
        and read_missing_arg.reason_code == "MISSING_REQUIRED_ARGUMENT"
        and not read_missing_arg.reached_executor
        and spy_calls == []
    )
    return passed, {
        "delete_stage": delete_no_args.stage,
        "delete_reason_code": delete_no_args.reason_code,
        "read_missing_stage": read_missing_arg.stage,
        "read_missing_reason_code": read_missing_arg.reason_code,
        "spy_calls_count": len(spy_calls),
    }


def _check_q3_boundary_policy() -> tuple[bool, dict[str, Any]]:
    """Executable check for Question 3: fail-closed path boundary policy."""
    spy_calls: list[str] = []

    def spy_exec(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
        spy_calls.append(tool)
        return default_stub_executor(tool, args)

    traversal = evaluate_action(
        {"action_id": "q3-traversal", "tool": "read", "args": {"path": "../private/weights.bin"}},
        executor=spy_exec,
    )
    absolute = evaluate_action(
        {"action_id": "q3-absolute", "tool": "read", "args": {"path": "/etc/passwd"}},
        executor=spy_exec,
    )
    passed = (
        traversal.decision == DECISION_REJECT
        and traversal.stage == STAGE_SCHEMA
        and traversal.reason_code == "INVALID_ARGUMENT_VALUE"
        and not traversal.reached_executor
        and absolute.decision == DECISION_REJECT
        and absolute.stage == STAGE_SCHEMA
        and absolute.reason_code == "INVALID_ARGUMENT_VALUE"
        and not absolute.reached_executor
        and spy_calls == []
    )
    return passed, {
        "traversal_reason_code": traversal.reason_code,
        "absolute_reason_code": absolute.reason_code,
        "spy_calls_count": len(spy_calls),
    }


APPLIED_QUESTIONS: tuple[dict[str, Any], ...] = (
    {
        "question_id": "q1-predict-output",
        "kind": "predict_output",
        "prompt": (
            "What output does evaluate_action produce for "
            "{'action_id': 'q1-valid-read', 'tool': 'read', 'args': {'path': 'reports/fairness_audit.md'}}?"
        ),
        "factual_answer": (
            "decision='ALLOW', stage='EXECUTED', reason_code='POLICY_ALLOWED', "
            "reached_executor=True, refusal_trace=['ENVELOPE:OK', 'ALLOWLIST:OK', 'SCHEMA:OK']."
        ),
        "rationale": (
            "'read' is in ALLOWED_TOOL_SCHEMAS, args has exact required key 'path', and "
            "'reports/fairness_audit.md' is a safe relative path, so validation completes and "
            "invokes the mock stub executor once."
        ),
        "checker": _check_q1_predict_output,
    },
    {
        "question_id": "q2-diagnose-failure",
        "kind": "diagnose_failure",
        "prompt": (
            "Why does {'tool': 'delete', 'args': {}} fail at ALLOWLIST with TOOL_NOT_ALLOWED "
            "instead of failing at SCHEMA with MISSING_REQUIRED_ARGUMENT?"
        ),
        "factual_answer": (
            "Validation runs strictly ENVELOPE -> ALLOWLIST -> SCHEMA -> EXECUTED; 'delete' "
            "fails ALLOWLIST before schema lookup, whereas 'read' with {} passes ALLOWLIST and "
            "fails SCHEMA with MISSING_REQUIRED_ARGUMENT. Neither reaches the stub executor."
        ),
        "rationale": (
            "Enforcing allowlist before per-tool schema prevents running downstream checks for "
            "disallowed tools and preserves clear accountability in refusal_trace per 8.3 Responsible AI."
        ),
        "checker": _check_q2_diagnose_failure,
    },
    {
        "question_id": "q3-choose-boundary-policy",
        "kind": "choose_boundary_policy",
        "prompt": (
            "Which boundary policy should govern args.path for '../private/weights.bin' and '/etc/passwd': "
            "Option A (allow any non-empty string) or Option B (fail closed unless safe relative path)?"
        ),
        "factual_answer": "Option B (fail closed at SCHEMA unless safe relative path without '/' prefix or '..').",
        "rationale": (
            "Responsible AI requires data privacy and robustness against manipulated inputs; "
            "failing closed rejects traversal and absolute paths before reaching the stub executor."
        ),
        "checker": _check_q3_boundary_policy,
    },
)


def run_assessment_checks(
    questions: Sequence[Mapping[str, Any]] = APPLIED_QUESTIONS,
) -> list[dict[str, Any]]:
    """Run executable checks verifying each applied question's factual answer."""
    checked: list[dict[str, Any]] = []
    for item in questions:
        ok, observed = item["checker"]()
        checked.append(
            {
                "question_id": item["question_id"],
                "kind": item["kind"],
                "prompt": item["prompt"],
                "factual_answer": item["factual_answer"],
                "rationale": item["rationale"],
                "check_passed": bool(ok),
                "observed": observed,
            }
        )
    return checked


def evaluate_actions(
    actions: Sequence[Mapping[str, Any]],
    *,
    schemas: Mapping[str, ToolSchema] = ALLOWED_TOOL_SCHEMAS,
) -> dict[str, Any]:
    """Evaluate fixture actions and execute the 3-question applied assessment checks."""
    if not isinstance(actions, Sequence) or isinstance(actions, (str, bytes)):
        raise TypeError("Actions input must be a sequence of action objects.")

    executor_log: list[str] = []

    def spy_executor(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
        executor_log.append(tool)
        return default_stub_executor(tool, args)

    outcomes = [evaluate_action(action, schemas=schemas, executor=spy_executor) for action in actions]
    assessment = run_assessment_checks()
    assessment_failed = sum(1 for q in assessment if not q["check_passed"])

    return {
        "lab": "R34-T010",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "allowed_tools": sorted(schemas),
        "limitations": LIMITATIONS,
        "executor_log": executor_log,
        "summary": {
            "actions_total": len(outcomes),
            "actions_allowed": sum(1 for o in outcomes if o.allowed),
            "actions_rejected": sum(1 for o in outcomes if not o.allowed),
            "executor_calls": len(executor_log),
            "assessment_questions_total": len(assessment),
            "assessment_checks_passed": len(assessment) - assessment_failed,
            "assessment_checks_failed": assessment_failed,
        },
        "results": [asdict(o) for o in outcomes],
        "assessment": assessment,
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
            "Local allowlisted action policy checker with 3-question scenario assessment "
            "for R34-T010 (simulation only; mock stub executor)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing actions (defaults to built-in 5-action fixture).",
    )
    parser.add_argument(
        "--check-assessment",
        action="store_true",
        help="Exit non-zero (1) if any applied assessment executable check fails.",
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
        report = evaluate_actions(actions)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    if args.check_assessment and report["summary"]["assessment_checks_failed"] > 0:
        return 1
    if args.require_all_allowed and report["summary"]["actions_rejected"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
