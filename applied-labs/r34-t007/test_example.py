"""Regression and unit tests for the R34-T007 worked security-scenario rubric."""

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


class TestWorkedExampleRegressionAndRubric(unittest.TestCase):
    """Executes the exact worked example as a regression test plus boundary/failure checks."""

    def test_exact_worked_example_regression_matches_expected_outputs(self) -> None:
        report = example.evaluate_scenarios(
            example.DEFAULT_SCENARIOS,
            expected_by_id=example.EXPECTED_WORKED_RESULTS,
        )
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertEqual(
            report["summary"],
            {"total": 3, "passed": 1, "flagged_for_review": 1, "failed": 1},
        )
        self.assertEqual(report["worked_regression"]["checked"], 3)
        self.assertEqual(report["worked_regression"]["mismatches"], 0)

        for item in report["results"]:
            expected = example.EXPECTED_WORKED_RESULTS[item["scenario_id"]]
            self.assertEqual(item["status"], expected["status"])
            self.assertEqual(item["missing_fields"], expected["missing_fields"])
            self.assertEqual(item["matched_threat_domains"], expected["matched_threat_domains"])
            self.assertEqual(item["matched_control_domains"], expected["matched_control_domains"])
            self.assertTrue(item["human_review_required"])
            self.assertGreaterEqual(len(item["worked_steps"]), 3)

    def test_complete_phishing_scenario_passes_and_requires_human_review(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[0])
        self.assertEqual(res.scenario_id, "t12-phishing-complete")
        self.assertEqual(res.status, example.STATUS_PASS)
        self.assertEqual(res.matched_threat_domains, ["phishing_social_engineering"])
        self.assertEqual(res.matched_control_domains, ["phishing_social_engineering"])
        self.assertTrue(res.human_review_required)

    def test_sqli_with_unrelated_ddos_control_is_flagged_for_review(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[1])
        self.assertEqual(res.scenario_id, "t12-sqli-unrelated-control")
        self.assertEqual(res.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(res.matched_threat_domains, ["sql_injection"])
        self.assertEqual(res.matched_control_domains, ["dos_ddos"])
        self.assertTrue(res.human_review_required)

    def test_missing_asset_fails(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[2])
        self.assertEqual(res.scenario_id, "t12-ransomware-missing-asset")
        self.assertEqual(res.status, example.STATUS_FAIL)
        self.assertEqual(res.missing_fields, ["asset"])

    def test_boundary_whitespace_asset_and_missing_residual_risk_fail(self) -> None:
        ws = dict(example.DEFAULT_SCENARIOS[0])
        ws["asset"] = "  \t\n "
        res_ws = example.evaluate_scenario(ws)
        self.assertEqual(res_ws.status, example.STATUS_FAIL)
        self.assertEqual(res_ws.missing_fields, ["asset"])

        no_rr = dict(example.DEFAULT_SCENARIOS[0])
        no_rr.pop("residual_risk")
        res_rr = example.evaluate_scenario(no_rr)
        self.assertEqual(res_rr.status, example.STATUS_FAIL)
        self.assertEqual(res_rr.missing_fields, ["residual_risk"])

    def test_boundary_unknown_threat_domain_is_flagged_for_review(self) -> None:
        novel = {
            "scenario_id": "t12-novel-threat",
            "lesson_section": "1.2 Common cybersecurity threats",
            "asset": "Firmware signing build node",
            "threat": "Supply-chain compiler trojan insertion during nightly release",
            "control": "Verify reproducible build hashes and hardware-backed signing keys",
            "residual_risk": "Third-party source dependencies still require manual audit.",
        }
        res = example.evaluate_scenario(novel)
        self.assertEqual(res.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(res.matched_threat_domains, [])
        self.assertTrue(res.human_review_required)

    def test_regression_helper_flags_deliberate_wrong_expectation(self) -> None:
        wrong_expected = dict(example.EXPECTED_WORKED_RESULTS)
        wrong_expected["t12-sqli-unrelated-control"] = {
            **example.EXPECTED_WORKED_RESULTS["t12-sqli-unrelated-control"],
            "status": example.STATUS_PASS,
        }
        report = example.evaluate_scenarios(example.DEFAULT_SCENARIOS, expected_by_id=wrong_expected)
        self.assertEqual(report["worked_regression"]["mismatches"], 1)

    def test_non_mapping_scenario_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            example.evaluate_scenario("not-a-dict")  # type: ignore[arg-type]


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI execution and non-zero failure exits."""

    def test_cli_verify_worked_exact_example_succeeds_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--verify-worked"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T007")
        self.assertEqual(payload["worked_regression"]["checked"], 3)
        self.assertEqual(payload["worked_regression"]["mismatches"], 0)
        self.assertEqual(
            [item["status"] for item in payload["results"]],
            ["PASS", "FLAG_FOR_REVIEW", "FAIL"],
        )

    def test_cli_require_pass_exits_nonzero_on_mixed_fixture(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-pass"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["failed"], 1)

    def test_cli_custom_passing_input_with_require_pass_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "passing.json"
            path.write_text(json.dumps([example.DEFAULT_SCENARIOS[0]]), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(EXAMPLE_SCRIPT), "--input", str(path), "--require-pass"],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"], {"total": 1, "passed": 1, "flagged_for_review": 0, "failed": 0})

    def test_cli_missing_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t007.json"],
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
            "    def test_wrong_verdict(self):\n"
            "        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[2])\n"
            "        self.assertEqual(res.status, example.STATUS_PASS)\n"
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
