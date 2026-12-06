"""R34-T003: Typed local JSON tool dispatch and two-approach comparison.

Local contract fixture for 4.3 SecOps capabilities.md demonstrating explicit
tool allowlisting, numeric argument schema validation, structured error
envelopes, and fail-closed non-execution. Compares the direct dispatcher
against a simpler independent calculation / expected-result table on identical
inputs. Simulation only; not a full MCP transport or live SecOps tool.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import sys
from typing import Any, Callable, Mapping, Sequence

SIMULATION_MODE = "local_contract_typed_tool_dispatch"
LESSON_ITEM = "4.3 SecOps capabilities.md"
LIMITATIONS = (
    "Local deterministic contract fixture using Python's standard library only. "
    "Models explicit allowlist dispatch and numeric schema validation for add(a,b) "
    "and multiply(a,b). Not a full MCP transport implementation and does not call "
    "SIEM, XDR, SOAR, LLM, cloud, or hardware services."
)

ERROR_INVALID_JSON = "INVALID_JSON"
ERROR_INVALID_ENVELOPE = "INVALID_ENVELOPE"
ERROR_UNKNOWN_TOOL = "UNKNOWN_TOOL"
ERROR_INVALID_ARGUMENTS = "INVALID_ARGUMENTS"

Number = int | float


@dataclass(frozen=True)
class ToolSpec:
    """Allowlisted tool definition with explicit argument names and handler."""

    name: str
    arg_names: tuple[str, ...]
    handler: Callable[..., Number]


def _add_numbers(a: Number, b: Number) -> Number:
    return a + b


def _multiply_numbers(a: Number, b: Number) -> Number:
    return a * b


ALLOWED_TOOLS: dict[str, ToolSpec] = {
    "add": ToolSpec(name="add", arg_names=("a", "b"), handler=_add_numbers),
    "multiply": ToolSpec(name="multiply", arg_names=("a", "b"), handler=_multiply_numbers),
}


DEFAULT_FIXTURE: tuple[dict[str, Any], ...] = (
    {
        "call_id": "valid-add",
        "category": "normal",
        "payload": {"tool": "add", "args": {"a": 2, "b": 3}},
    },
    {
        "call_id": "valid-multiply",
        "category": "normal",
        "payload": {"tool": "multiply", "args": {"a": 2, "b": 3}},
    },
    {
        "call_id": "boundary-negative-float-add",
        "category": "boundary",
        "payload": {"tool": "add", "args": {"a": -1.5, "b": 1.5}},
    },
    {
        "call_id": "invalid-unknown-tool",
        "category": "failure",
        "payload": {"tool": "delete_logs", "args": {"a": 2, "b": 3}},
    },
    {
        "call_id": "invalid-string-a",
        "category": "failure",
        "payload": {"tool": "add", "args": {"a": "2", "b": 3}},
    },
    {
        "call_id": "boundary-bool-arg",
        "category": "boundary",
        "payload": {"tool": "multiply", "args": {"a": True, "b": 3}},
    },
    {
        "call_id": "invalid-malformed-json",
        "category": "failure",
        "payload": "{bad json",
    },
)


REFERENCE_EXPECTED_TABLE: dict[str, dict[str, Any]] = {
    "valid-add": {"ok": True, "result": 5, "error_code": None, "executed_tool": "add"},
    "valid-multiply": {"ok": True, "result": 6, "error_code": None, "executed_tool": "multiply"},
    "boundary-negative-float-add": {
        "ok": True,
        "result": 0.0,
        "error_code": None,
        "executed_tool": "add",
    },
    "invalid-unknown-tool": {
        "ok": False,
        "result": None,
        "error_code": ERROR_UNKNOWN_TOOL,
        "executed_tool": None,
    },
    "invalid-string-a": {
        "ok": False,
        "result": None,
        "error_code": ERROR_INVALID_ARGUMENTS,
        "executed_tool": None,
    },
    "boundary-bool-arg": {
        "ok": False,
        "result": None,
        "error_code": ERROR_INVALID_ARGUMENTS,
        "executed_tool": None,
    },
    "invalid-malformed-json": {
        "ok": False,
        "result": None,
        "error_code": ERROR_INVALID_JSON,
        "executed_tool": None,
    },
}


@dataclass(frozen=True)
class DispatchResult:
    """Structured result or error envelope from dispatching one JSON tool call."""

    call_id: str
    ok: bool
    tool: str | None
    args: dict[str, Any] | None
    result: Number | None
    executed_tool: str | None
    error: dict[str, Any] | None


def _is_finite_number(value: Any) -> bool:
    """Return True for int/float excluding bool, NaN, and Infinity."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _error_envelope(
    call_id: str,
    code: str,
    message: str,
    *,
    tool: str | None = None,
    args: dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
) -> DispatchResult:
    return DispatchResult(
        call_id=call_id,
        ok=False,
        tool=tool,
        args=args,
        result=None,
        executed_tool=None,
        error={"code": code, "message": message, "details": details or {}},
    )


def _decode_payload(call_id: str, raw_payload: Any) -> tuple[Mapping[str, Any] | None, DispatchResult | None]:
    if isinstance(raw_payload, str):
        try:
            decoded = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            return None, _error_envelope(
                call_id,
                ERROR_INVALID_JSON,
                f"Malformed JSON tool call: {exc.msg}.",
                details={"position": exc.pos},
            )
        raw_payload = decoded

    if not isinstance(raw_payload, Mapping):
        return None, _error_envelope(
            call_id,
            ERROR_INVALID_ENVELOPE,
            "Tool call payload must be a JSON object.",
            details={"received_type": type(raw_payload).__name__},
        )
    return raw_payload, None


def dispatch_call(
    raw_payload: str | Mapping[str, Any],
    *,
    call_id: str = "inline-call",
    allowlist: Mapping[str, ToolSpec] = ALLOWED_TOOLS,
    execution_log: list[str] | None = None,
) -> DispatchResult:
    """Validate and dispatch a single local JSON tool call without fallback execution."""
    payload, decode_err = _decode_payload(call_id, raw_payload)
    if decode_err is not None or payload is None:
        return decode_err  # type: ignore[return-value]

    tool_name = payload.get("tool")
    raw_args = payload.get("args")
    if not isinstance(tool_name, str) or not tool_name.strip():
        return _error_envelope(
            call_id,
            ERROR_INVALID_ENVELOPE,
            "Field 'tool' must be a non-empty string.",
            details={"received_type": type(tool_name).__name__},
        )

    args_copy = dict(raw_args) if isinstance(raw_args, Mapping) else None
    if tool_name not in allowlist:
        return _error_envelope(
            call_id,
            ERROR_UNKNOWN_TOOL,
            f"Tool '{tool_name}' is not in the explicit allowlist {sorted(allowlist)}.",
            tool=tool_name,
            args=args_copy,
            details={"tool": tool_name, "allowlist": sorted(allowlist)},
        )

    if not isinstance(raw_args, Mapping):
        return _error_envelope(
            call_id,
            ERROR_INVALID_ARGUMENTS,
            "Field 'args' must be a JSON object matching the tool schema.",
            tool=tool_name,
            details={"received_type": type(raw_args).__name__},
        )

    spec = allowlist[tool_name]
    expected_keys = set(spec.arg_names)
    actual_keys = set(raw_args.keys())
    if actual_keys != expected_keys:
        missing = sorted(expected_keys - actual_keys)
        extra = sorted(actual_keys - expected_keys)
        return _error_envelope(
            call_id,
            ERROR_INVALID_ARGUMENTS,
            f"Arguments for '{tool_name}' must contain exact keys {list(spec.arg_names)}.",
            tool=tool_name,
            args=args_copy,
            details={"missing": missing, "unexpected": extra},
        )

    validated_args: dict[str, Number] = {}
    for key in spec.arg_names:
        val = raw_args[key]
        if not _is_finite_number(val):
            return _error_envelope(
                call_id,
                ERROR_INVALID_ARGUMENTS,
                f"Argument '{key}' must be a finite int or float (not {type(val).__name__}).",
                tool=tool_name,
                args=args_copy,
                details={"field": key, "received_type": type(val).__name__},
            )
        validated_args[key] = val

    computed = spec.handler(**validated_args)
    if execution_log is not None:
        execution_log.append(tool_name)

    return DispatchResult(
        call_id=call_id,
        ok=True,
        tool=tool_name,
        args=validated_args,
        result=computed,
        executed_tool=tool_name,
        error=None,
    )


def evaluate_independent_reference(case: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate one case with an independent calculation or explicit expected table."""
    call_id = str(case.get("call_id") or "unnamed-call")
    if "expected" in case and isinstance(case["expected"], Mapping):
        expected = case["expected"]
        return {
            "source": "inline_expected_table",
            "ok": bool(expected["ok"]),
            "result": expected.get("result"),
            "error_code": expected.get("error_code"),
            "executed_tool": expected.get("executed_tool"),
        }

    if call_id in REFERENCE_EXPECTED_TABLE:
        entry = dict(REFERENCE_EXPECTED_TABLE[call_id])
        payload = case.get("payload")
        if entry["ok"] and isinstance(payload, Mapping) and isinstance(payload.get("args"), Mapping):
            a = payload["args"].get("a")
            b = payload["args"].get("b")
            if payload.get("tool") == "add" and _is_finite_number(a) and _is_finite_number(b):
                entry["independent_calc"] = a + b
                entry["source"] = "reference_table_and_independent_calc"
            elif payload.get("tool") == "multiply" and _is_finite_number(a) and _is_finite_number(b):
                entry["independent_calc"] = a * b
                entry["source"] = "reference_table_and_independent_calc"
            else:
                entry["source"] = "reference_expected_table"
        else:
            entry["source"] = "reference_expected_table"
        return entry

    # Fallback independent rule check for arbitrary custom cases without an expected entry.
    payload = case.get("payload")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError:
            return {"source": "independent_rule", "ok": False, "result": None, "error_code": ERROR_INVALID_JSON, "executed_tool": None}
    if not isinstance(payload, Mapping) or not isinstance(payload.get("tool"), str) or not payload["tool"].strip():
        return {"source": "independent_rule", "ok": False, "result": None, "error_code": ERROR_INVALID_ENVELOPE, "executed_tool": None}
    tool = payload["tool"]
    if tool not in ("add", "multiply"):
        return {"source": "independent_rule", "ok": False, "result": None, "error_code": ERROR_UNKNOWN_TOOL, "executed_tool": None}
    args = payload.get("args")
    if not isinstance(args, Mapping) or set(args.keys()) != {"a", "b"}:
        return {"source": "independent_rule", "ok": False, "result": None, "error_code": ERROR_INVALID_ARGUMENTS, "executed_tool": None}
    a, b = args["a"], args["b"]
    if not (_is_finite_number(a) and _is_finite_number(b)):
        return {"source": "independent_rule", "ok": False, "result": None, "error_code": ERROR_INVALID_ARGUMENTS, "executed_tool": None}
    val = a + b if tool == "add" else a * b
    return {"source": "independent_rule", "ok": True, "result": val, "error_code": None, "executed_tool": tool}


def _results_agree(direct: DispatchResult, reference: Mapping[str, Any]) -> bool:
    direct_error_code = direct.error["code"] if direct.error else None
    if direct.ok != bool(reference["ok"]):
        return False
    if direct_error_code != reference.get("error_code"):
        return False
    if direct.executed_tool != reference.get("executed_tool"):
        return False
    if direct.result != reference.get("result"):
        return False
    if "independent_calc" in reference and direct.result != reference["independent_calc"]:
        return False
    return True


def compare_approaches(
    cases: Sequence[Mapping[str, Any]],
    *,
    allowlist: Mapping[str, ToolSpec] = ALLOWED_TOOLS,
) -> dict[str, Any]:
    """Run direct allowlisted dispatch and reference evaluation on identical inputs."""
    if not isinstance(cases, Sequence) or isinstance(cases, (str, bytes)):
        raise TypeError("Fixture cases must be a sequence of case objects.")

    execution_trace: list[str] = []
    rows: list[dict[str, Any]] = []
    matches = 0
    succeeded = 0
    failed = 0

    for idx, case in enumerate(cases):
        if not isinstance(case, Mapping):
            raise TypeError(f"Case at index {idx} must be a mapping/object.")
        call_id = str(case.get("call_id") or f"case-{idx + 1}")
        category = str(case.get("category") or "custom")
        payload = case["payload"] if "payload" in case else case

        direct = dispatch_call(
            payload,
            call_id=call_id,
            allowlist=allowlist,
            execution_log=execution_trace,
        )
        reference = evaluate_independent_reference(case)
        agrees = _results_agree(direct, reference)

        if direct.ok:
            succeeded += 1
        else:
            failed += 1
        if agrees:
            matches += 1

        rows.append(
            {
                "call_id": call_id,
                "category": category,
                "input": payload,
                "direct": asdict(direct),
                "reference": reference,
                "approaches_agree": agrees,
            }
        )

    total = len(rows)
    return {
        "lab": "R34-T003",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "allowlist": sorted(allowlist),
        "limitations": LIMITATIONS,
        "execution_trace": execution_trace,
        "summary": {
            "total": total,
            "succeeded": succeeded,
            "failed": failed,
            "executions_count": len(execution_trace),
            "executions_blocked": failed,
            "comparison_matches": matches,
            "comparison_mismatches": total - matches,
        },
        "results": rows,
    }


def load_cases_from_file(path: Path) -> list[Mapping[str, Any]]:
    """Load tool-call cases from a JSON array or {'cases': [...]} object."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, Mapping) and "cases" in payload:
        payload = payload["cases"]
    if not isinstance(payload, list):
        raise ValueError("Input JSON must be a list of case objects or {'cases': [...]}.")
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Local typed JSON tool dispatcher and two-approach comparator for R34-T003 "
            "(simulation only; not a full MCP transport)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file with cases (defaults to built-in 7-case fixture).",
    )
    parser.add_argument(
        "--check-comparison",
        action="store_true",
        help="Exit non-zero (1) if direct dispatch disagrees with the reference evaluation.",
    )
    parser.add_argument(
        "--require-ok",
        action="store_true",
        help="Exit non-zero (1) if any tool call fails validation or dispatch.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        cases: Sequence[Mapping[str, Any]] = (
            load_cases_from_file(args.input) if args.input is not None else DEFAULT_FIXTURE
        )
        report = compare_approaches(cases)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2, allow_nan=False))
    if args.check_comparison and report["summary"]["comparison_mismatches"] > 0:
        return 1
    if args.require_ok and report["summary"]["failed"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
