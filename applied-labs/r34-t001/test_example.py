"""Unit and subprocess tests for the R34-T001 security-scenario rubric checker."""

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


class TestScenarioRubric(unittest.TestCase):
    """Tests normal, boundary, and failure rubric outcomes."""

    def test_default_fixture_contains_three_module6_scenarios(self) -> None:
        report = example.evaluate_scenarios(example.DEFAULT_SCENARIOS)
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertEqual(
            report["summary"],
            {"total": 3, "passed": 1, "flagged_for_review": 1, "failed": 1},
        )

    def test_complete_aligned_scenario_passes_and_requires_human_review(self) -> None:
        result = example.evaluate_scenario(example.DEFAULT_SCENARIOS[0])
        self.assertEqual(result.scenario_id, "m6-patching-complete")
        self.assertEqual(result.status, example.STATUS_PASS)
        self.assertEqual(result.missing_fields, [])
        self.assertIn("patching_vulnerability", result.matched_threat_domains)
        self.assertIn("patching_vulnerability", result.matched_control_domains)
        self.assertTrue(result.human_review_required)

    def test_unrelated_control_is_flagged_for_review(self) -> None:
        result = example.evaluate_scenario(example.DEFAULT_SCENARIOS[1])
        self.assertEqual(result.scenario_id, "m6-cspm-unrelated-control")
        self.assertEqual(result.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(result.missing_fields, [])
        self.assertEqual(result.matched_threat_domains, ["cloud_posture"])
        self.assertEqual(result.matched_control_domains, ["endpoint_hygiene"])
        self.assertTrue(result.human_review_required)

    def test_missing_asset_fails(self) -> None:
        result = example.evaluate_scenario(example.DEFAULT_SCENARIOS[2])
        self.assertEqual(result.scenario_id, "m6-container-missing-asset")
        self.assertEqual(result.status, example.STATUS_FAIL)
        self.assertEqual(result.missing_fields, ["asset"])

    def test_boundary_whitespace_asset_fails(self) -> None:
        scenario = dict(example.DEFAULT_SCENARIOS[0])
        scenario["asset"] = "   \t\n"
        result = example.evaluate_scenario(scenario)
        self.assertEqual(result.status, example.STATUS_FAIL)
        self.assertEqual(result.missing_fields, ["asset"])

    def test_boundary_missing_residual_risk_fails(self) -> None:
        scenario = dict(example.DEFAULT_SCENARIOS[0])
        scenario.pop("residual_risk")
        result = example.evaluate_scenario(scenario)
        self.assertEqual(result.status, example.STATUS_FAIL)
        self.assertEqual(result.missing_fields, ["residual_risk"])

    def test_boundary_unknown_threat_domain_is_flagged_for_review(self) -> None:
        scenario = {
            "scenario_id": "m6-novel-threat",
            "lesson_section": "6.1 Infrastructure security key concepts",
            "asset": "Border network gateway",
            "threat": "Unexpected BGP route hijacking on upstream transit peer",
            "control": "Deploy RPKI route origin validation",
            "residual_risk": "Peers without RPKI enforcement can still propagate invalid routes.",
        }
        result = example.evaluate_scenario(scenario)
        self.assertEqual(result.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(result.matched_threat_domains, [])
        self.assertTrue(result.human_review_required)

    def test_boundary_unrelated_control_mentioning_container_word_is_flagged(self) -> None:
        scenario = {
            "scenario_id": "m6-container-unrelated-word",
            "lesson_section": "6.1 Container security & 6.2 CNAPP",
            "asset": "Production Kubernetes worker node",
            "threat": "Container escape from a privileged runtime",
            "control": "Keep the container team seating chart updated monthly",
            "residual_risk": "Privilege escalation risk remains until runtime controls are applied.",
        }
        result = example.evaluate_scenario(scenario)
        self.assertEqual(result.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(result.matched_threat_domains, ["container_runtime"])
        self.assertEqual(result.matched_control_domains, [])
        self.assertTrue(result.human_review_required)

    def test_non_mapping_scenario_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            example.evaluate_scenario("not-a-dict")  # type: ignore[arg-type]


class TestCliAndSubprocessChecks(unittest.TestCase):
    """Verifies fresh-process CLI behavior and nonzero failure exits."""

    def test_cli_default_run_succeeds_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T001")
        self.assertEqual(payload["mode"], example.SIMULATION_MODE)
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
            fixture_path = Path(tmpdir) / "passing.json"
            fixture_path.write_text(
                json.dumps([example.DEFAULT_SCENARIOS[0]]),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(EXAMPLE_SCRIPT),
                    "--input",
                    str(fixture_path),
                    "--require-pass",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"], {"total": 1, "passed": 1, "flagged_for_review": 0, "failed": 0})

    def test_cli_missing_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t001.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_deliberate_wrong_result_causes_unittest_nonzero_exit(self) -> None:
        probe = (
            "import sys, unittest\n"
            f"sys.path.insert(0, {str(LAB_DIR)!r})\n"
            "import example\n"
            "class DeliberateWrongCheck(unittest.TestCase):\n"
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
