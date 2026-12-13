"""Unit and subprocess tests for the R34-T008 failure-and-recovery rubric."""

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


class TestModule4FailureAndRecoveryRubric(unittest.TestCase):
    """Tests documented missing-data failure, recovery, and Module 4 rubric checks."""

    def test_failure_then_recovery_sequence_succeeds_without_state_leak(self) -> None:
        report = example.evaluate_scenarios(example.DEFAULT_SCENARIOS)
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertEqual(
            report["summary"],
            {
                "total": 3,
                "passed": 1,
                "flagged_for_review": 1,
                "failed": 1,
                "failure_then_recovery_verified": True,
            },
        )
        first, second, third = report["results"]
        self.assertEqual(first["status"], example.STATUS_FAIL)
        self.assertEqual(first["missing_fields"], ["asset"])
        self.assertEqual(first["error_code"], "MISSING_REQUIRED_DATA")
        self.assertIn("asset", first["error_explanation"])

        self.assertEqual(second["status"], example.STATUS_PASS)
        self.assertTrue(second["recovered_after_failure"])
        self.assertIsNone(second["error_code"])
        self.assertTrue(second["human_review_required"])

        self.assertEqual(third["status"], example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(third["error_code"], "UNRELATED_CONTROL")
        self.assertFalse(third["recovered_after_failure"])

    def test_missing_asset_explains_error_and_provides_recovery_hint(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[0])
        self.assertEqual(res.status, example.STATUS_FAIL)
        self.assertEqual(res.missing_fields, ["asset"])
        self.assertIsNotNone(res.error_explanation)
        self.assertIsNotNone(res.recovery_hint)

    def test_complete_soc_siem_scenario_passes_and_requires_human_review(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[1])
        self.assertEqual(res.status, example.STATUS_PASS)
        self.assertIn("siem_log_monitoring", res.matched_threat_domains)
        self.assertIn("siem_log_monitoring", res.matched_control_domains)
        self.assertTrue(res.human_review_required)

    def test_unrelated_printer_control_on_xdr_threat_is_flagged_for_review(self) -> None:
        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[2])
        self.assertEqual(res.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(res.matched_threat_domains, ["xdr_incident_response"])
        self.assertEqual(res.matched_control_domains, ["facility_inventory"])
        self.assertTrue(res.human_review_required)

    def test_boundary_whitespace_asset_and_missing_residual_risk_fail(self) -> None:
        ws = dict(example.DEFAULT_SCENARIOS[1])
        ws["asset"] = "   \t\n"
        res_ws = example.evaluate_scenario(ws)
        self.assertEqual(res_ws.status, example.STATUS_FAIL)
        self.assertEqual(res_ws.missing_fields, ["asset"])

        no_rr = dict(example.DEFAULT_SCENARIOS[1])
        no_rr.pop("residual_risk")
        res_rr = example.evaluate_scenario(no_rr)
        self.assertEqual(res_rr.status, example.STATUS_FAIL)
        self.assertEqual(res_rr.missing_fields, ["residual_risk"])

    def test_boundary_unknown_threat_domain_is_flagged_for_review(self) -> None:
        novel = {
            "scenario_id": "m4-novel-threat",
            "lesson_section": "4.1 SecOps key concepts",
            "asset": "Cloud DNS resolver cluster",
            "threat": "Covert DNS tunneling exfiltrating beacon payloads",
            "control": "Inspect DNS query entropy and block unknown external resolvers",
            "residual_risk": "Low-bandwidth DNS queries require analyst threat hunting.",
        }
        res = example.evaluate_scenario(novel)
        self.assertEqual(res.status, example.STATUS_FLAG_FOR_REVIEW)
        self.assertEqual(res.error_code, "UNKNOWN_THREAT_DOMAIN")
        self.assertTrue(res.human_review_required)

    def test_non_mapping_scenario_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            example.evaluate_scenario("not-a-dict")  # type: ignore[arg-type]


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI execution and non-zero failure exits."""

    def test_cli_require_recovery_succeeds_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-recovery"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T008")
        self.assertTrue(payload["summary"]["failure_then_recovery_verified"])
        self.assertEqual(
            [item["status"] for item in payload["results"]],
            ["FAIL", "PASS", "FLAG_FOR_REVIEW"],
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

    def test_cli_require_recovery_exits_nonzero_when_no_recovery_occurs(self) -> None:
        fail_only = [example.DEFAULT_SCENARIOS[0]]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "fail_only.json"
            path.write_text(json.dumps(fail_only), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(EXAMPLE_SCRIPT), "--input", str(path), "--require-recovery"],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["summary"]["failure_then_recovery_verified"])

    def test_cli_missing_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t008.json"],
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
            "        res = example.evaluate_scenario(example.DEFAULT_SCENARIOS[0])\n"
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
