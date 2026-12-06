"""Unit and subprocess tests for the R34-T004 capability negotiation contract."""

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


class TestCapabilityNegotiationAndInvariants(unittest.TestCase):
    """Tests capability intersection, pre-dispatch gating, state trace, and invariants."""

    def test_baseline_client_server_intersection_negotiates_only_tools(self) -> None:
        dispatched: list[str] = []
        result = example.run_scenario(
            example.DEFAULT_SCENARIOS[0],
            dispatch_handler=dispatched.append,
        )
        self.assertTrue(result["invariants_passed"], msg=result["invariant_violations"])
        final = result["final_output"]
        self.assertEqual(final["negotiated_capabilities"], ["tools"])
        self.assertEqual(dispatched, ["tools"])
        self.assertEqual(final["dispatched_capabilities_count"], 1)

        invocations = final["invocations"]
        self.assertEqual(invocations[0]["requested_capability"], "tools")
        self.assertEqual(invocations[0]["decision"], example.DECISION_ALLOW)
        self.assertTrue(invocations[0]["dispatched"])

        self.assertEqual(invocations[1]["requested_capability"], "resources")
        self.assertEqual(invocations[1]["decision"], example.DECISION_REJECT)
        self.assertFalse(invocations[1]["dispatched"])
        self.assertEqual(invocations[1]["reason_code"], example.REASON_NOT_NEGOTIATED)

        self.assertEqual(invocations[2]["requested_capability"], "prompts")
        self.assertEqual(invocations[2]["decision"], example.DECISION_REJECT)
        self.assertFalse(invocations[2]["dispatched"])

    def test_intermediate_state_trace_records_every_step_accurately(self) -> None:
        result = example.run_scenario(example.DEFAULT_SCENARIOS[0])
        trace = result["state_trace"]
        self.assertEqual(
            [snap["action"] for snap in trace],
            ["init", "discover", "negotiate", "invoke:tools", "invoke:resources", "invoke:prompts"],
        )
        self.assertEqual([snap["phase"] for snap in trace], [
            example.PHASE_INIT,
            example.PHASE_DISCOVERED,
            example.PHASE_NEGOTIATED,
            example.PHASE_NEGOTIATED,
            example.PHASE_NEGOTIATED,
            example.PHASE_NEGOTIATED,
        ])
        self.assertEqual([snap["dispatch_count"] for snap in trace], [0, 0, 0, 1, 1, 1])
        self.assertEqual(trace[2]["negotiated_capabilities"], ["tools"])
        self.assertTrue(trace[3]["last_dispatched"])
        self.assertFalse(trace[4]["last_dispatched"])
        self.assertFalse(trace[5]["last_dispatched"])

    def test_boundary_disjoint_sets_negotiate_empty_and_reject_all(self) -> None:
        dispatched: list[str] = []
        result = example.run_scenario(
            example.DEFAULT_SCENARIOS[1],
            dispatch_handler=dispatched.append,
        )
        self.assertTrue(result["invariants_passed"])
        self.assertEqual(result["final_output"]["negotiated_capabilities"], [])
        self.assertEqual(result["state_trace"][2]["active_gate"], "CLOSED_EMPTY_INTERSECTION")
        self.assertEqual(dispatched, [])
        self.assertFalse(result["final_output"]["invocations"][0]["dispatched"])

    def test_failure_invoke_before_negotiate_is_rejected_before_dispatch(self) -> None:
        dispatched: list[str] = []
        result = example.run_scenario(
            example.DEFAULT_SCENARIOS[2],
            dispatch_handler=dispatched.append,
        )
        self.assertTrue(result["invariants_passed"])
        self.assertEqual(result["final_output"]["final_phase"], example.PHASE_DISCOVERED)
        self.assertEqual(dispatched, [])
        inv = result["final_output"]["invocations"][0]
        self.assertEqual(inv["decision"], example.DECISION_REJECT)
        self.assertEqual(inv["reason_code"], example.REASON_SESSION_NOT_NEGOTIATED)
        self.assertFalse(inv["dispatched"])

    def test_boundary_invalid_blank_or_non_string_capability_invocation(self) -> None:
        session = example.NegotiationSession()
        session.discover(["tools"], ["tools"])
        session.negotiate()
        blank_out = session.invoke("   ")
        int_out = session.invoke(123)
        self.assertEqual(blank_out.decision, example.DECISION_REJECT)
        self.assertEqual(blank_out.reason_code, example.REASON_INVALID_CAPABILITY)
        self.assertEqual(int_out.decision, example.DECISION_REJECT)
        self.assertEqual(int_out.reason_code, example.REASON_INVALID_CAPABILITY)
        self.assertEqual(session.dispatch_count, 0)

    def test_invariant_checker_detects_corrupted_output_or_trace(self) -> None:
        result = example.run_scenario(example.DEFAULT_SCENARIOS[0])
        tampered_output = dict(result["final_output"])
        tampered_output["negotiated_capabilities"] = ["tools", "resources"]
        violations = example.verify_state_invariants(result["state_trace"], tampered_output)
        self.assertGreater(len(violations), 0)

        tampered_trace = [dict(s) for s in result["state_trace"]]
        tampered_trace[4]["last_dispatched"] = True
        trace_violations = example.verify_state_invariants(tampered_trace, result["final_output"])
        self.assertGreater(len(trace_violations), 0)


class TestCliFreshProcessChecks(unittest.TestCase):
    """Verifies fresh-process CLI execution and non-zero failure exits."""

    def test_cli_check_invariants_passes_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--check-invariants"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T004")
        self.assertEqual(payload["mode"], example.SIMULATION_MODE)
        self.assertEqual(payload["external_services"], "none")
        self.assertEqual(
            payload["summary"],
            {
                "scenarios_total": 3,
                "invariants_passed": 3,
                "invariants_failed": 0,
                "invocations_total": 5,
                "invocations_allowed": 1,
                "invocations_rejected_before_dispatch": 4,
            },
        )

    def test_cli_require_all_allowed_exits_nonzero_on_mixed_fixture(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-all-allowed"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["invocations_rejected_before_dispatch"], 4)

    def test_cli_custom_passing_input_with_require_all_allowed_exits_zero(self) -> None:
        passing = [
            {
                "scenario_id": "only-tools",
                "client_capabilities": ["tools", "resources"],
                "server_capabilities": ["tools", "prompts"],
                "invocations": ["tools"],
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
                    "--check-invariants",
                    "--require-all-allowed",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["invocations_allowed"], 1)
        self.assertEqual(payload["summary"]["invocations_rejected_before_dispatch"], 0)

    def test_cli_invalid_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t004.json"],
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
            "    def test_expect_resources_allowed(self):\n"
            "        res = example.run_scenario(example.DEFAULT_SCENARIOS[0])\n"
            "        self.assertTrue(res['final_output']['invocations'][1]['dispatched'])\n"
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
