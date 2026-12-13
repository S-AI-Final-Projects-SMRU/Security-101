"""R34-T009: Local server-launch config validation, secret redaction, and evaluation experiment.

Local contract simulation for 7.2 Data security capabilities.md. Validates server-launch
records (command, argument array, explicitly named env keys), redacts all environment
values without launching any process, and compares three controlled policy configurations
on identical inputs. Simulation only; standard library only.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

SIMULATION_MODE = "local_simulation_config_validation_experiment"
LESSON_ITEM = "7.2 Data security capabilities.md"
LIMITATIONS = (
    "Local deterministic simulation using Python's standard library only. Validates JSON "
    "launch records in memory and never invokes subprocess/OS process creation. Does not "
    "read real OS environment variables, query a secrets vault/KMS, run live DLP software, "
    "or measure real-world model accuracy."
)

REDACTED_PLACEHOLDER = "[REDACTED]"
ENV_KEY_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*$")
DEFAULT_ALLOWED_ENV_KEYS: frozenset[str] = frozenset(
    {"API_TOKEN", "DB_PASSWORD", "LOG_LEVEL", "PORT"}
)

STATUS_VALID = "VALID"
STATUS_INVALID = "INVALID"


@dataclass(frozen=True)
class ValidationPolicy:
    """Controlled configuration profile for launch-record validation and reporting."""

    policy_name: str
    enforce_env_allowlist: bool
    include_redacted_keys: bool
    trade_off_note: str


CONTROLLED_POLICIES: tuple[ValidationPolicy, ...] = (
    ValidationPolicy(
        policy_name="strict_explicit_env",
        enforce_env_allowlist=True,
        include_redacted_keys=True,
        trade_off_note=(
            "Enforces explicit env key allowlist and displays redacted key names; "
            "highest least-privilege safety (4/4 strict match) at the cost of maintaining "
            "the allowlist and slightly larger report bytes."
        ),
    ),
    ValidationPolicy(
        policy_name="schema_only_any_key",
        enforce_env_allowlist=False,
        include_redacted_keys=True,
        trade_off_note=(
            "Requires valid ENV_KEY syntax without an allowlist; avoids allowlist upkeep "
            "but permits undeclared keys like DEBUG_DUMP (3/4 vs strict policy)."
        ),
    ),
    ValidationPolicy(
        policy_name="key_count_only_redacted",
        enforce_env_allowlist=True,
        include_redacted_keys=False,
        trade_off_note=(
            "Enforces strict allowlist validation while emitting only env_key_count instead of "
            "key names; smallest report size with reduced key-level audit visibility."
        ),
    ),
)


DEFAULT_CONFIGS: tuple[dict[str, Any], ...] = (
    {
        "config_id": "valid-local-server",
        "category": "normal",
        "command": "python3",
        "args": ["-m", "http.server", "8080"],
        "env": {
            "API_TOKEN": "FAKE_TEST_TOKEN_DO_NOT_LEAK_991",
            "DB_PASSWORD": "FAKE_DB_SECRET_VALUE_882",
            "LOG_LEVEL": "info",
        },
    },
    {
        "config_id": "invalid-missing-command",
        "category": "failure",
        "command": "",
        "args": ["--port", "8080"],
        "env": {"API_TOKEN": "FAKE_MISSING_CMD_TOKEN_773"},
    },
    {
        "config_id": "invalid-string-args",
        "category": "failure",
        "command": "python3",
        "args": "--port 8080",
        "env": {"PORT": "8080"},
    },
    {
        "config_id": "boundary-undeclared-env-key",
        "category": "boundary",
        "command": "python3",
        "args": ["-m", "http.server", "9000"],
        "env": {
            "API_TOKEN": "FAKE_BOUNDARY_TOKEN_664",
            "DEBUG_DUMP": "FAKE_UNDECLARED_SECRET_555",
        },
    },
)

STRICT_EXPECTED_VERDICTS: dict[str, str] = {
    "valid-local-server": STATUS_VALID,
    "invalid-missing-command": STATUS_INVALID,
    "invalid-string-args": STATUS_INVALID,
    "boundary-undeclared-env-key": STATUS_INVALID,
}


@dataclass(frozen=True)
class ValidationResult:
    """Redacted validation outcome for a single launch configuration."""

    config_id: str
    status: str
    valid: bool
    launched_process: bool
    command: str | None
    args_count: int
    redacted_env: dict[str, str] | None
    env_key_count: int
    reason_code: str
    reason: str


def _invalid_result(
    config_id: str,
    *,
    command: str | None,
    args_count: int,
    env_key_count: int,
    reason_code: str,
    reason: str,
) -> ValidationResult:
    return ValidationResult(
        config_id=config_id,
        status=STATUS_INVALID,
        valid=False,
        launched_process=False,
        command=command,
        args_count=args_count,
        redacted_env=None,
        env_key_count=env_key_count,
        reason_code=reason_code,
        reason=reason,
    )


def validate_launch_config(
    raw_config: Mapping[str, Any],
    *,
    allowed_env_keys: frozenset[str] = DEFAULT_ALLOWED_ENV_KEYS,
    policy: ValidationPolicy = CONTROLLED_POLICIES[0],
) -> ValidationResult:
    """Validate command, argument array, and explicit env keys; redact all env values."""
    if not isinstance(raw_config, Mapping):
        return _invalid_result(
            "invalid-config",
            command=None,
            args_count=0,
            env_key_count=0,
            reason_code="INVALID_CONFIG_OBJECT",
            reason="Launch configuration must be a JSON object.",
        )

    config_id = str(raw_config.get("config_id") or "unnamed-config").strip()
    raw_command = raw_config.get("command")
    raw_args = raw_config.get("args")
    raw_env = raw_config.get("env")

    if not isinstance(raw_command, str) or not raw_command.strip():
        return _invalid_result(
            config_id,
            command=None,
            args_count=0,
            env_key_count=len(raw_env) if isinstance(raw_env, Mapping) else 0,
            reason_code="MISSING_COMMAND",
            reason="Field 'command' must be a non-empty string.",
        )

    command = raw_command.strip()

    if isinstance(raw_args, str):
        return _invalid_result(
            config_id,
            command=command,
            args_count=0,
            env_key_count=len(raw_env) if isinstance(raw_env, Mapping) else 0,
            reason_code="ARGS_NOT_ARRAY",
            reason="Field 'args' must be an explicit string array, not a single string.",
        )

    if not isinstance(raw_args, list):
        return _invalid_result(
            config_id,
            command=command,
            args_count=0,
            env_key_count=len(raw_env) if isinstance(raw_env, Mapping) else 0,
            reason_code="INVALID_ARGS_TYPE",
            reason="Field 'args' must be a JSON array of strings.",
        )

    for idx, arg in enumerate(raw_args):
        if not isinstance(arg, str) or not arg:
            return _invalid_result(
                config_id,
                command=command,
                args_count=len(raw_args),
                env_key_count=len(raw_env) if isinstance(raw_env, Mapping) else 0,
                reason_code="INVALID_ARG_ELEMENT",
                reason=f"Argument at index {idx} must be a non-empty string.",
            )

    if not isinstance(raw_env, Mapping):
        return _invalid_result(
            config_id,
            command=command,
            args_count=len(raw_args),
            env_key_count=0,
            reason_code="INVALID_ENV_OBJECT",
            reason="Field 'env' must be a mapping of explicit environment keys to values.",
        )

    redacted: dict[str, str] = {}
    for key in sorted(raw_env.keys()):
        if not isinstance(key, str) or not ENV_KEY_PATTERN.match(key):
            return _invalid_result(
                config_id,
                command=command,
                args_count=len(raw_args),
                env_key_count=len(raw_env),
                reason_code="INVALID_ENV_KEY_NAME",
                reason="Environment keys must be explicit uppercase identifier strings (A-Z, 0-9, _).",
            )
        if policy.enforce_env_allowlist and key not in allowed_env_keys:
            return _invalid_result(
                config_id,
                command=command,
                args_count=len(raw_args),
                env_key_count=len(raw_env),
                reason_code="UNDECLARED_ENV_KEY",
                reason=f"Environment key '{key}' is not in the explicit allowed_env_keys set.",
            )
        val = raw_env[key]
        if not isinstance(val, str) or not val:
            return _invalid_result(
                config_id,
                command=command,
                args_count=len(raw_args),
                env_key_count=len(raw_env),
                reason_code="INVALID_ENV_VALUE",
                reason=f"Environment value for key '{key}' must be a non-empty string (value redacted).",
            )
        redacted[key] = REDACTED_PLACEHOLDER

    return ValidationResult(
        config_id=config_id,
        status=STATUS_VALID,
        valid=True,
        launched_process=False,
        command=command,
        args_count=len(raw_args),
        redacted_env=redacted if policy.include_redacted_keys else None,
        env_key_count=len(redacted),
        reason_code="CONFIG_VALID_REDACTED",
        reason=(
            "Configuration validated with redacted environment summary; process was not launched."
        ),
    )


def count_secret_leaks(
    raw_configs: Sequence[Mapping[str, Any]],
    serialized_output: str,
) -> int:
    """Count raw non-empty env values from raw_configs that appear in serialized_output."""
    leaks = 0
    for cfg in raw_configs:
        if not isinstance(cfg, Mapping):
            continue
        env = cfg.get("env")
        if not isinstance(env, Mapping):
            continue
        for value in env.values():
            if isinstance(value, str) and len(value) >= 4 and value in serialized_output:
                leaks += 1
    return leaks


def evaluate_policy(
    configs: Sequence[Mapping[str, Any]],
    *,
    policy: ValidationPolicy = CONTROLLED_POLICIES[0],
    expected_verdicts: Mapping[str, str] = STRICT_EXPECTED_VERDICTS,
) -> dict[str, Any]:
    """Run one controlled policy across configs and measure correctness, leaks, and size."""
    results = [validate_launch_config(cfg, policy=policy) for cfg in configs]
    result_dicts = [asdict(r) for r in results]
    serialized = json.dumps(result_dicts, sort_keys=True)
    secret_leaks = count_secret_leaks(configs, serialized)

    checked = 0
    matches = 0
    for res in results:
        if res.config_id in expected_verdicts:
            checked += 1
            if res.status == expected_verdicts[res.config_id]:
                matches += 1

    return {
        "policy_name": policy.policy_name,
        "enforce_env_allowlist": policy.enforce_env_allowlist,
        "include_redacted_keys": policy.include_redacted_keys,
        "trade_off_note": policy.trade_off_note,
        "metrics": {
            "total": len(results),
            "valid": sum(1 for r in results if r.valid),
            "invalid": sum(1 for r in results if not r.valid),
            "process_launches": sum(1 for r in results if r.launched_process),
            "secret_leaks": secret_leaks,
            "strict_expected_checked": checked,
            "strict_expected_matches": matches,
            "correctness_rate": round(matches / checked, 4) if checked else 0.0,
            "serialized_report_bytes": len(serialized.encode("utf-8")),
        },
        "results": result_dicts,
    }


def run_evaluation_experiment(
    configs: Sequence[Mapping[str, Any]] = DEFAULT_CONFIGS,
    *,
    policies: Sequence[ValidationPolicy] = CONTROLLED_POLICIES,
    expected_verdicts: Mapping[str, str] = STRICT_EXPECTED_VERDICTS,
) -> dict[str, Any]:
    """Compare controlled validation configurations on identical inputs."""
    if not isinstance(configs, Sequence) or isinstance(configs, (str, bytes)):
        raise TypeError("Configs input must be a sequence of configuration objects.")

    runs = [
        evaluate_policy(configs, policy=p, expected_verdicts=expected_verdicts) for p in policies
    ]
    strict_run = runs[0]
    return {
        "lab": "R34-T009",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "process_launched": False,
        "limitations": LIMITATIONS,
        "primary_summary": strict_run["metrics"],
        "primary_results": strict_run["results"],
        "experiment_comparison": [
            {
                "policy_name": r["policy_name"],
                "metrics": r["metrics"],
                "trade_off_note": r["trade_off_note"],
            }
            for r in runs
        ],
    }


def load_configs_from_file(path: Path) -> list[Mapping[str, Any]]:
    """Load launch configurations from a JSON array or {'configs': [...]} object."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, Mapping) and "configs" in payload:
        payload = payload["configs"]
    if not isinstance(payload, list):
        raise ValueError("Input JSON must be a list of config objects or {'configs': [...]}.")
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Local launch-config validation, redaction, and 3-policy evaluation experiment "
            "for R34-T009 (simulation only; never launches processes)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file containing configs (defaults to built-in 4-config fixture).",
    )
    parser.add_argument(
        "--check-contract",
        action="store_true",
        help="Exit non-zero (1) if strict correctness < 1.0, any process launches, or any secret leaks.",
    )
    parser.add_argument(
        "--require-all-valid",
        action="store_true",
        help="Exit non-zero (1) if any configuration record fails validation.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        configs: Sequence[Mapping[str, Any]] = (
            load_configs_from_file(args.input) if args.input is not None else DEFAULT_CONFIGS
        )
        report = run_evaluation_experiment(configs)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    summary = report["primary_summary"]
    if args.check_contract:
        if (
            summary["secret_leaks"] > 0
            or summary["process_launches"] > 0
            or summary["strict_expected_matches"] != summary["strict_expected_checked"]
        ):
            return 1
    if args.require_all_valid and summary["invalid"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
