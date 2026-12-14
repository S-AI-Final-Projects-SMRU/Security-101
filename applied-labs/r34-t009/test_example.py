"""Unit and subprocess tests for the R34-T009 config validation and experiment."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import example  # noqa: E402

EXAMPLE_SCRIPT = LAB_DIR / "example.py"


class TestLaunchConfigValidationAndExperiment(unittest.TestCase):
    """Tests config validation boundaries, secret redaction, non-launch, and 3-policy experiment."""

    def test_valid_config_produces_redacted_summary_without_launching(self) -> None:
        cfg = example.DEFAULT_CONFIGS[0]
        res = example.validate_launch_config(cfg)
        self.assertTrue(res.valid)
        self.assertEqual(res.status, example.STATUS_VALID)
        self.assertFalse(res.launched_process)
        self.assertEqual(res.command, "python3")
        self.assertEqual(res.args_count, 3)
        self.assertEqual(
            res.redacted_env,
            {
                "API_TOKEN": example.REDACTED_PLACEHOLDER,
                "DB_PASSWORD": example.REDACTED_PLACEHOLDER,
                "LOG_LEVEL": example.REDACTED_PLACEHOLDER,
            },
        )
        serialized = json.dumps(res.__dict__)
        self.assertNotIn("FAKE_TEST_TOKEN_DO_NOT_LEAK_991", serialized)
        self.assertNotIn("FAKE_DB_SECRET_VALUE_882", serialized)

    def test_missing_command_fails_without_leaking_env_secret(self) -> None:
        cfg = example.DEFAULT_CONFIGS[1]
        res = example.validate_launch_config(cfg)
        self.assertFalse(res.valid)
        self.assertEqual(res.status, example.STATUS_INVALID)
        self.assertEqual(res.reason_code, "MISSING_COMMAND")
        self.assertFalse(res.launched_process)
        self.assertNotIn("FAKE_MISSING_CMD_TOKEN_773", json.dumps(res.__dict__))

    def test_single_string_args_fails(self) -> None:
        cfg = example.DEFAULT_CONFIGS[2]
        res = example.validate_launch_config(cfg)
        self.assertFalse(res.valid)
        self.assertEqual(res.status, example.STATUS_INVALID)
        self.assertEqual(res.reason_code, "ARGS_NOT_ARRAY")
        self.assertFalse(res.launched_process)

    def test_boundary_undeclared_env_key_rejected_under_strict_policy(self) -> None:
        cfg = example.DEFAULT_CONFIGS[3]
        strict_res = example.validate_launch_config(cfg, policy=example.CONTROLLED_POLICIES[0])
        schema_only_res = example.validate_launch_config(cfg, policy=example.CONTROLLED_POLICIES[1])
        self.assertFalse(strict_res.valid)
        self.assertEqual(strict_res.reason_code, "UNDECLARED_ENV_KEY")
        self.assertTrue(schema_only_res.valid)
        self.assertNotIn("FAKE_UNDECLARED_SECRET_555", json.dumps(strict_res.__dict__))
        self.assertNotIn("FAKE_UNDECLARED_SECRET_555", json.dumps(schema_only_res.__dict__))

    def test_boundary_bad_env_key_format_and_non_string_env_value_fail_safely(self) -> None:
        bad_key = {"config_id": "bad-key", "command": "python3", "args": ["-V"], "env": {"api_token": "x"}}
        res_key = example.validate_launch_config(bad_key)
        self.assertEqual(res_key.reason_code, "INVALID_ENV_KEY_NAME")

        bad_val = {
            "config_id": "bad-val",
            "command": "python3",
            "args": ["-V"],
            "env": {"API_TOKEN": 12345},
        }
        res_val = example.validate_launch_config(bad_val)
        self.assertEqual(res_val.reason_code, "INVALID_ENV_VALUE")
        self.assertNotIn("12345", json.dumps(res_val.__dict__))

    def test_three_controlled_policies_experiment_metrics_and_tradeoffs(self) -> None:
        report = example.run_evaluation_experiment(example.DEFAULT_CONFIGS)
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertFalse(report["process_launched"])

        comp = {item["policy_name"]: item["metrics"] for item in report["experiment_comparison"]}
        self.assertEqual(len(comp), 3)
        for metrics in comp.values():
            self.assertEqual(metrics["secret_leaks"], 0)
            self.assertEqual(metrics["process_launches"], 0)

        self.assertEqual(comp["strict_explicit_env"]["correctness_rate"], 1.0)
        self.assertEqual(comp["schema_only_any_key"]["correctness_rate"], 0.75)
        self.assertEqual(comp["key_count_only_redacted"]["correctness_rate"], 1.0)
        self.assertLess(
            comp["key_count_only_redacted"]["serialized_report_bytes"],
            comp["strict_explicit_env"]["serialized_report_bytes"],
        )


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI execution and non-zero failure exits."""

    def test_cli_check_contract_passes_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--check-contract"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T009")
        self.assertEqual(payload["primary_summary"]["secret_leaks"], 0)
        self.assertEqual(payload["primary_summary"]["process_launches"], 0)
        self.assertEqual(payload["primary_summary"]["correctness_rate"], 1.0)

    def test_cli_require_all_valid_exits_nonzero_on_mixed_fixture(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-all-valid"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["primary_summary"]["invalid"], 3)

    def test_cli_custom_valid_config_with_require_all_valid_exits_zero(self) -> None:
        valid_only = [example.DEFAULT_CONFIGS[0]]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "valid.json"
            path.write_text(json.dumps(valid_only), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(EXAMPLE_SCRIPT), "--input", str(path), "--require-all-valid"],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["primary_summary"]["valid"], 1)
        self.assertEqual(payload["primary_summary"]["secret_leaks"], 0)

    def test_cli_missing_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t009.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_deliberate_wrong_unittest_assertion_exits_nonzero(self) -> None:
        probe = (
            "import sys, unittest\n"
            f"sys.path.insert(0, {str(LAB_DIR)!r})\n"
            "import example\n"
            "class DeliberateWrongAssertion(unittest.TestCase):\n"
            "    def test_expect_string_args_valid(self):\n"
            "        res = example.validate_launch_config(example.DEFAULT_CONFIGS[2])\n"
            "        self.assertTrue(res.valid)\n"
            "unittest.main()\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Ran 1 test", proc.stderr)
        self.assertIn("FAILED (failures=1)", proc.stderr)


if __name__ == "__main__":
    unittest.main()
