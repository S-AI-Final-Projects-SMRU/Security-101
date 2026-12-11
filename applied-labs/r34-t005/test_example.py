"""Unit and subprocess tests for the R34-T005 rubric and offline service adapter."""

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


class TestModule7RubricAndOfflineAdapter(unittest.TestCase):
    """Tests normal, boundary, failure, and callable adapter behavior."""

    def test_default_fixture_summary_and_mock_disclosure(self) -> None:
        report = example.evaluate_scenarios(example.DEFAULT_SCENARIOS)
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertTrue(report["mock_adapter"]["is_mock"])
        self.assertGreaterEqual(len(report["mock_adapter"]["does_not_establish"]), 3)
        self.assertEqual(
            report["summary"],
            {"total": 3, "passed": 1, "flagged_for_review": 1, "failed": 1},
        )

    def test_complete_dlp_scenario_passes_and_requires_human_review(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[0])
        self.assertEqual(res.scenario_id, "m7-dlp-complete")
        self.assertEqual(res.status, example.STATUS_PASS)
        self.assertEqual(res.missing_fields, [])
        self.assertIn("data_loss_prevention", res.matched_threat_domains)
        self.assertIn("data_loss_prevention", res.matched_control_domains)
        self.assertTrue(res.adapter_is_mock)
        self.assertTrue(res.human_review_required)

    def test_unrelated_control_is_flagged_for_review(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[1])
        self.assertEqual(res.scenario_id, "m7-retention-unrelated-control")
        self.assertEqual(res.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(res.missing_fields, [])
        self.assertEqual(res.matched_threat_domains, ["data_lifecycle_retention"])
        self.assertEqual(res.matched_control_domains, ["endpoint_antivirus"])
        self.assertTrue(res.human_review_required)

    def test_missing_asset_fails_and_skips_adapter(self) -> None:
        calls: list[tuple[str, str]] = []

        def spy_adapter(threat: str, control: str) -> example.AdapterAlignmentResult:
            calls.append((threat, control))
            return example.local_module7_alignment_adapter(threat, control)

        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[2], alignment_adapter=spy_adapter)
        self.assertEqual(res.scenario_id, "m7-insider-missing-asset")
        self.assertEqual(res.status, example.STATUS_FAIL)
        self.assertEqual(res.missing_fields, ["asset"])
        self.assertEqual(calls, [])

    def test_callable_adapter_interface_can_be_swapped_for_custom_stub(self) -> None:
        recorded: list[tuple[str, str]] = []

        def stub_adapter(threat: str, control: str) -> example.AdapterAlignmentResult:
            recorded.append((threat, control))
            return example.AdapterAlignmentResult(
                adapter_name="custom_test_stub",
                is_mock=True,
                matched_threat_domains=["data_classification"],
                matched_control_domains=["insider_risk"],
                aligned_domains=[],
            )

        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[0], alignment_adapter=stub_adapter)
        self.assertEqual(len(recorded), 1)
        self.assertEqual(res.adapter_name, "custom_test_stub")
        self.assertEqual(res.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertTrue(res.human_review_required)

    def test_boundary_whitespace_asset_and_missing_residual_risk_fail(self) -> None:
        whitespace_asset = dict(example.DEFAULT_SCENARIOS[0])
        whitespace_asset["asset"] = "  \n\t "
        res_asset = example.evaluate_scenario(whitespace_asset)
        self.assertEqual(res_asset.status, example.STATUS_FAIL)
        self.assertEqual(res_asset.missing_fields, ["asset"])

        no_residual = dict(example.DEFAULT_SCENARIOS[0])
        no_residual.pop("residual_risk")
        res_residual = example.evaluate_scenario(no_residual)
        self.assertEqual(res_residual.status, example.STATUS_FAIL)
        self.assertEqual(res_residual.missing_fields, ["residual_risk"])

    def test_boundary_unknown_threat_domain_is_flagged_for_review(self) -> None:
        novel = {
            "scenario_id": "m7-novel-threat",
            "lesson_section": "7.1 Data security key concepts",
            "asset": "Encrypted analytics lake",
            "threat": "Side-channel acoustic leakage from cold-storage vault",
            "control": "Deploy acoustic dampening and Faraday shielding",
            "residual_risk": "Physical facility inspections remain necessary.",
        }
        res = example.evaluate_scenario(novel)
        self.assertEqual(res.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(res.matched_threat_domains, [])
        self.assertTrue(res.human_review_required)

    def test_invalid_adapter_or_scenario_type_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            example.evaluate_scenario("not-a-dict")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            example.evaluate_scenario(example.DEFAULT_SCENARIOS[0], alignment_adapter="not-callable")  # type: ignore[arg-type]


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI execution and non-zero failure exits."""

    def test_cli_default_run_succeeds_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T005")
        self.assertEqual(payload["external_services"], "none")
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
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t005.json"],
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
