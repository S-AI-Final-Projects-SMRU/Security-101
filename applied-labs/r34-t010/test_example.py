"""Unit and subprocess tests for the R34-T010 allowlisted policy and assessment."""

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


class TestPolicyAndScenarioAssessment(unittest.TestCase):
    """Tests allowlist/schema enforcement, stub isolation, and 3 applied assessment checks."""

    def test_allowed_read_with_valid_path_passes_and_reaches_stub_executor(self) -> None:
        calls: list[tuple[str, dict[str, str]]] = []

        def spy_exec(tool: str, args: dict[str, str]) -> dict[str, str]:
            calls.append((tool, dict(args)))
            return {"status": "ok", "tool": tool}

        out = example.evaluate_action(example.DEFAULT_ACTIONS[0], executor=spy_exec)  # type: ignore[arg-type]
        self.assertTrue(out.allowed)
        self.assertEqual(out.decision, example.DECISION_ALLOW)
        self.assertEqual(out.stage, example.STAGE_EXECUTED)
        self.assertTrue(out.reached_executor)
        self.assertEqual(calls, [("read", {"path": "reports/fairness_audit.md"})])

    def test_unknown_delete_tool_rejected_and_never_reaches_stub_executor(self) -> None:
        calls: list[str] = []
        out = example.evaluate_action(
            example.DEFAULT_ACTIONS[1],
            executor=lambda tool, args: calls.append(tool) or {},
        )
        self.assertFalse(out.allowed)
        self.assertEqual(out.decision, example.DECISION_REJECT)
        self.assertEqual(out.stage, example.STAGE_ALLOWLIST)
        self.assertEqual(out.reason_code, "TOOL_NOT_ALLOWED")
        self.assertFalse(out.reached_executor)
        self.assertIsNone(out.stub_result)
        self.assertEqual(calls, [])

    def test_missing_required_argument_rejected_and_never_reaches_stub_executor(self) -> None:
        calls: list[str] = []
        out = example.evaluate_action(
            example.DEFAULT_ACTIONS[2],
            executor=lambda tool, args: calls.append(tool) or {},
        )
        self.assertFalse(out.allowed)
        self.assertEqual(out.stage, example.STAGE_SCHEMA)
        self.assertEqual(out.reason_code, "MISSING_REQUIRED_ARGUMENT")
        self.assertFalse(out.reached_executor)
        self.assertEqual(calls, [])

    def test_boundary_traversal_and_extra_arg_rejected_before_executor(self) -> None:
        calls: list[str] = []
        traversal = example.evaluate_action(
            example.DEFAULT_ACTIONS[3],
            executor=lambda tool, args: calls.append(tool) or {},
        )
        extra = example.evaluate_action(
            example.DEFAULT_ACTIONS[4],
            executor=lambda tool, args: calls.append(tool) or {},
        )
        self.assertEqual(traversal.reason_code, "INVALID_ARGUMENT_VALUE")
        self.assertEqual(extra.reason_code, "UNEXPECTED_ARGUMENT")
        self.assertFalse(traversal.reached_executor)
        self.assertFalse(extra.reached_executor)
        self.assertEqual(calls, [])

    def test_boundary_invalid_envelope_and_summarize_action(self) -> None:
        bad = example.evaluate_action("not-a-dict")  # type: ignore[arg-type]
        self.assertFalse(bad.allowed)
        self.assertEqual(bad.stage, example.STAGE_ENVELOPE)

        ok_sum = example.evaluate_action(
            {"action_id": "sum-ok", "tool": "summarize", "args": {"doc_id": "rai-8.3"}}
        )
        self.assertTrue(ok_sum.allowed)
        self.assertTrue(ok_sum.reached_executor)

    def test_all_three_applied_assessment_questions_pass_executable_checks(self) -> None:
        report = example.evaluate_actions(example.DEFAULT_ACTIONS)
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertEqual(report["executor_log"], ["read"])
        self.assertEqual(
            report["summary"],
            {
                "actions_total": 5,
                "actions_allowed": 1,
                "actions_rejected": 4,
                "executor_calls": 1,
                "assessment_questions_total": 3,
                "assessment_checks_passed": 3,
                "assessment_checks_failed": 0,
            },
        )
        kinds = [q["kind"] for q in report["assessment"]]
        self.assertEqual(
            kinds,
            ["predict_output", "diagnose_failure", "choose_boundary_policy"],
        )
        for q in report["assessment"]:
            self.assertTrue(q["check_passed"], msg=q)
            self.assertTrue(bool(q["rationale"]))


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI execution and non-zero failure exits."""

    def test_cli_check_assessment_passes_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--check-assessment"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T010")
        self.assertEqual(payload["summary"]["assessment_checks_passed"], 3)
        self.assertEqual(payload["summary"]["assessment_checks_failed"], 0)

    def test_cli_require_all_allowed_exits_nonzero_on_mixed_fixture(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-all-allowed"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["actions_rejected"], 4)

    def test_cli_custom_allowed_fixture_with_require_all_allowed_exits_zero(self) -> None:
        passing = [
            {
                "action_id": "ok-read",
                "tool": "read",
                "args": {"path": "docs/notes.md"},
            }
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "passing.json"
            path.write_text(json.dumps(passing), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(EXAMPLE_SCRIPT),
                    "--input",
                    str(path),
                    "--check-assessment",
                    "--require-all-allowed",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["actions_allowed"], 1)
        self.assertEqual(payload["summary"]["actions_rejected"], 0)

    def test_cli_missing_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t010.json"],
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
            "    def test_expect_delete_allowed(self):\n"
            "        out = example.evaluate_action(example.DEFAULT_ACTIONS[1])\n"
            "        self.assertTrue(out.allowed)\n"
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
