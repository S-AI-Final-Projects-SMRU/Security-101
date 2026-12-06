"""Unit and subprocess tests for the R34-T003 typed tool dispatch contract."""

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


class TestTypedToolDispatch(unittest.TestCase):
    """Tests normal, boundary, failure, non-execution, and comparison behavior."""

    def test_add_returns_five(self) -> None:
        log: list[str] = []
        res = example.dispatch_call(
            {"tool": "add", "args": {"a": 2, "b": 3}},
            call_id="t-add",
            execution_log=log,
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.result, 5)
        self.assertEqual(res.executed_tool, "add")
        self.assertIsNone(res.error)
        self.assertEqual(log, ["add"])

    def test_multiply_returns_six(self) -> None:
        log: list[str] = []
        res = example.dispatch_call(
            '{"tool": "multiply", "args": {"a": 2, "b": 3}}',
            call_id="t-mul",
            execution_log=log,
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.result, 6)
        self.assertEqual(res.executed_tool, "multiply")
        self.assertIsNone(res.error)
        self.assertEqual(log, ["multiply"])

    def test_boundary_negative_and_float_values_succeed(self) -> None:
        res = example.dispatch_call({"tool": "add", "args": {"a": -1.5, "b": 1.5}})
        self.assertTrue(res.ok)
        self.assertEqual(res.result, 0.0)

    def test_unknown_tool_returns_structured_error_and_executes_nothing(self) -> None:
        invoked: list[tuple[str, float, float]] = []
        spy_allowlist = {
            "add": example.ToolSpec("add", ("a", "b"), lambda a, b: invoked.append(("add", a, b)) or a + b),
            "multiply": example.ToolSpec(
                "multiply", ("a", "b"), lambda a, b: invoked.append(("multiply", a, b)) or a * b
            ),
        }
        log: list[str] = []
        res = example.dispatch_call(
            {"tool": "delete_logs", "args": {"a": 2, "b": 3}},
            allowlist=spy_allowlist,
            execution_log=log,
        )
        self.assertFalse(res.ok)
        self.assertIsNone(res.result)
        self.assertIsNone(res.executed_tool)
        assert res.error is not None
        self.assertEqual(res.error["code"], example.ERROR_UNKNOWN_TOOL)
        self.assertEqual(invoked, [])
        self.assertEqual(log, [])

    def test_string_a_returns_structured_error_and_executes_nothing(self) -> None:
        invoked: list[str] = []
        spy_allowlist = {
            "add": example.ToolSpec("add", ("a", "b"), lambda a, b: invoked.append("add") or a + b),
            "multiply": example.ToolSpec(
                "multiply", ("a", "b"), lambda a, b: invoked.append("multiply") or a * b
            ),
        }
        res = example.dispatch_call(
            {"tool": "add", "args": {"a": "2", "b": 3}},
            allowlist=spy_allowlist,
        )
        self.assertFalse(res.ok)
        self.assertIsNone(res.result)
        self.assertIsNone(res.executed_tool)
        assert res.error is not None
        self.assertEqual(res.error["code"], example.ERROR_INVALID_ARGUMENTS)
        self.assertEqual(res.error["details"]["field"], "a")
        self.assertEqual(invoked, [])

    def test_boundary_bool_nan_missing_and_extra_args_fail_closed(self) -> None:
        bad_calls = [
            {"tool": "multiply", "args": {"a": True, "b": 3}},
            {"tool": "add", "args": {"a": float("nan"), "b": 3}},
            {"tool": "add", "args": {"a": 2}},
            {"tool": "add", "args": {"a": 2, "b": 3, "c": 4}},
        ]
        log: list[str] = []
        for payload in bad_calls:
            res = example.dispatch_call(payload, execution_log=log)
            self.assertFalse(res.ok)
            self.assertIsNone(res.executed_tool)
            assert res.error is not None
            self.assertEqual(res.error["code"], example.ERROR_INVALID_ARGUMENTS)
        self.assertEqual(log, [])

    def test_malformed_json_and_bad_envelope_fail_without_execution(self) -> None:
        log: list[str] = []
        bad_json = example.dispatch_call("{bad json", execution_log=log)
        self.assertFalse(bad_json.ok)
        assert bad_json.error is not None
        self.assertEqual(bad_json.error["code"], example.ERROR_INVALID_JSON)

        bad_env = example.dispatch_call(["not", "an", "object"], execution_log=log)  # type: ignore[arg-type]
        self.assertFalse(bad_env.ok)
        assert bad_env.error is not None
        self.assertEqual(bad_env.error["code"], example.ERROR_INVALID_ENVELOPE)
        self.assertEqual(log, [])

    def test_two_approaches_agree_on_identical_fixture_inputs(self) -> None:
        report = example.compare_approaches(example.DEFAULT_FIXTURE)
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertEqual(report["execution_trace"], ["add", "multiply", "add"])
        self.assertEqual(
            report["summary"],
            {
                "total": 7,
                "succeeded": 3,
                "failed": 4,
                "executions_count": 3,
                "executions_blocked": 4,
                "comparison_matches": 7,
                "comparison_mismatches": 0,
            },
        )

    def test_deliberate_wrong_expected_result_triggers_comparison_mismatch(self) -> None:
        wrong_cases = [
            {
                "call_id": "deliberate-wrong-add",
                "category": "mismatch-probe",
                "payload": {"tool": "add", "args": {"a": 2, "b": 3}},
                "expected": {"ok": True, "result": 999, "error_code": None, "executed_tool": "add"},
            }
        ]
        report = example.compare_approaches(wrong_cases)
        self.assertEqual(report["summary"]["comparison_mismatches"], 1)
        self.assertFalse(report["results"][0]["approaches_agree"])


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI execution and non-zero failure exits."""

    def test_cli_check_comparison_passes_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--check-comparison"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T003")
        self.assertEqual(payload["summary"]["comparison_mismatches"], 0)
        self.assertEqual(payload["results"][0]["direct"]["result"], 5)
        self.assertEqual(payload["results"][1]["direct"]["result"], 6)

    def test_cli_require_ok_exits_nonzero_on_mixed_fixture(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-ok"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["failed"], 4)

    def test_cli_check_comparison_exits_nonzero_on_wrong_expected_table(self) -> None:
        wrong_fixture = [
            {
                "call_id": "wrong-multiply",
                "payload": {"tool": "multiply", "args": {"a": 2, "b": 3}},
                "expected": {"ok": True, "result": 5, "error_code": None, "executed_tool": "multiply"},
            }
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            fixture_path = Path(tmpdir) / "wrong_expected.json"
            fixture_path.write_text(json.dumps(wrong_fixture), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(EXAMPLE_SCRIPT),
                    "--input",
                    str(fixture_path),
                    "--check-comparison",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["comparison_mismatches"], 1)

    def test_deliberate_wrong_unittest_assertion_exits_nonzero(self) -> None:
        probe = (
            "import sys, unittest\n"
            f"sys.path.insert(0, {str(LAB_DIR)!r})\n"
            "import example\n"
            "class DeliberateWrongAssertion(unittest.TestCase):\n"
            "    def test_wrong_add(self):\n"
            "        res = example.dispatch_call({'tool': 'add', 'args': {'a': 2, 'b': 3}})\n"
            "        self.assertEqual(res.result, 6)\n"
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
