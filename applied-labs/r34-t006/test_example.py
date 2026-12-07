"""Unit and subprocess tests for the R34-T006 allowlisted action policy refactor."""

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


class TestAllowlistedActionPolicyAndRefactor(unittest.TestCase):
    """Tests policy enforcement, stub isolation, and baseline/refactored equivalence."""

    def test_allowed_read_with_valid_path_passes_and_reaches_stub_executor(self) -> None:
        calls: list[tuple[str, dict[str, str]]] = []

        def spy_exec(tool: str, args: dict[str, str]) -> dict[str, str]:
            calls.append((tool, dict(args)))
            return {"status": "ok", "tool": tool}

        out = example.evaluate_action_refactored(example.DEFAULT_ACTIONS[0], executor=spy_exec)  # type: ignore[arg-type]
        self.assertTrue(out.allowed)
        self.assertEqual(out.decision, example.DECISION_ALLOW)
        self.assertEqual(out.stage, example.STAGE_EXECUTED)
        self.assertTrue(out.reached_executor)
        self.assertEqual(calls, [("read", {"path": "docs/policy.md"})])

    def test_unknown_delete_tool_rejected_and_never_reaches_stub_executor(self) -> None:
        calls: list[str] = []
        out = example.evaluate_action_refactored(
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
        out = example.evaluate_action_refactored(
            example.DEFAULT_ACTIONS[2],
            executor=lambda tool, args: calls.append(tool) or {},
        )
        self.assertFalse(out.allowed)
        self.assertEqual(out.decision, example.DECISION_REJECT)
        self.assertEqual(out.stage, example.STAGE_SCHEMA)
        self.assertEqual(out.reason_code, "MISSING_REQUIRED_ARGUMENT")
        self.assertFalse(out.reached_executor)
        self.assertEqual(calls, [])

    def test_boundary_extra_arg_and_traversal_path_rejected_before_executor(self) -> None:
        calls: list[str] = []
        extra = example.evaluate_action_refactored(
            example.DEFAULT_ACTIONS[3],
            executor=lambda tool, args: calls.append(tool) or {},
        )
        traversal = example.evaluate_action_refactored(
            example.DEFAULT_ACTIONS[4],
            executor=lambda tool, args: calls.append(tool) or {},
        )
        self.assertEqual(extra.reason_code, "UNEXPECTED_ARGUMENT")
        self.assertEqual(traversal.reason_code, "INVALID_ARGUMENT_VALUE")
        self.assertFalse(extra.reached_executor)
        self.assertFalse(traversal.reached_executor)
        self.assertEqual(calls, [])

    def test_boundary_envelope_and_summarize_tool_contract(self) -> None:
        bad_env = example.validate_action_policy("not-a-dict")  # type: ignore[arg-type]
        self.assertFalse(bad_env.allowed)
        self.assertEqual(bad_env.stage, example.STAGE_ENVELOPE)

        valid_sum = example.evaluate_action_refactored(
            {"action_id": "ok-sum", "tool": "summarize", "args": {"doc_id": "sec-8.1"}}
        )
        self.assertTrue(valid_sum.allowed)
        self.assertTrue(valid_sum.reached_executor)

    def test_baseline_and_refactored_equivalence_holds_across_fixture(self) -> None:
        report = example.verify_baseline_refactored_equivalence(example.DEFAULT_ACTIONS)
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertEqual(report["extracted_responsibility"], "validate_action_policy")
        self.assertEqual(report["baseline_executor_log"], ["read"])
        self.assertEqual(report["refactored_executor_log"], ["read"])
        self.assertEqual(
            report["summary"],
            {
                "total": 5,
                "allowed": 1,
                "rejected": 4,
                "equivalence_matches": 5,
                "equivalence_mismatches": 0,
            },
        )


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI behavior and non-zero failure exits."""

    def test_cli_check_equivalence_passes_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--check-equivalence"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T006")
        self.assertEqual(payload["summary"]["equivalence_mismatches"], 0)
        self.assertEqual(payload["refactored_executor_log"], ["read"])

    def test_cli_require_all_allowed_exits_nonzero_on_mixed_fixture(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-all-allowed"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["rejected"], 4)

    def test_cli_custom_allowed_fixture_with_require_all_allowed_exits_zero(self) -> None:
        passing = [
            {
                "action_id": "read-only",
                "tool": "read",
                "args": {"path": "notes/summary.md"},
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
                    "--check-equivalence",
                    "--require-all-allowed",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["allowed"], 1)
        self.assertEqual(payload["summary"]["rejected"], 0)

    def test_cli_missing_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t006.json"],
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
            "        out = example.evaluate_action_refactored(example.DEFAULT_ACTIONS[1])\n"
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
