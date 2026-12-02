"""Unit and subprocess checks for the R34-T002 access-policy matrix evaluator."""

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


class TestAccessPolicyMatrix(unittest.TestCase):
    """Covers smallest valid, boundary, and invalid access-policy cases."""

    def test_default_fixture_summary_and_simulation_metadata(self) -> None:
        report = example.evaluate_requests(example.DEFAULT_REQUESTS)
        self.assertEqual(report["lab"], "R34-T002")
        self.assertEqual(report["mode"], example.SIMULATION_MODE)
        self.assertEqual(report["external_services"], "none")
        self.assertEqual(report["summary"]["total"], 5)
        self.assertEqual(report["summary"]["allowed"], 1)
        self.assertEqual(report["summary"]["denied"], 4)
        self.assertEqual(report["summary"]["expected_checked"], 5)
        self.assertEqual(report["summary"]["expected_mismatches"], 0)

    def test_reader_may_read_public(self) -> None:
        res = example.evaluate_request(
            {"case_id": "reader-read-public", "role": "reader", "action": "read", "resource": "public"}
        )
        self.assertEqual(res.decision, example.DECISION_ALLOW)
        self.assertTrue(res.allowed)
        self.assertEqual(res.reason_code, example.REASON_EXPLICIT_ALLOW)
        self.assertEqual(res.matched_allow_rules, ["allow-reader-read-public"])
        self.assertEqual(res.matched_deny_rules, [])

    def test_reader_cannot_write_public_default_deny(self) -> None:
        res = example.evaluate_request(
            {"case_id": "reader-write-public", "role": "reader", "action": "write", "resource": "public"}
        )
        self.assertEqual(res.decision, example.DECISION_DENY)
        self.assertFalse(res.allowed)
        self.assertEqual(res.reason_code, example.REASON_DEFAULT_DENY)
        self.assertEqual(res.matched_allow_rules, [])
        self.assertEqual(res.matched_deny_rules, [])

    def test_explicit_deny_overrides_matching_allow_regardless_of_rule_order(self) -> None:
        req = {"case_id": "conflict", "role": "editor", "action": "read", "resource": "restricted"}
        res_allow_first = example.evaluate_request(req, example.DEFAULT_POLICY_MATRIX)
        res_deny_first = example.evaluate_request(req, list(reversed(example.DEFAULT_POLICY_MATRIX)))

        for res in (res_allow_first, res_deny_first):
            self.assertEqual(res.decision, example.DECISION_DENY)
            self.assertFalse(res.allowed)
            self.assertEqual(res.reason_code, example.REASON_EXPLICIT_DENY_OVERRIDES_ALLOW)
            self.assertEqual(res.matched_allow_rules, ["allow-editor-read-restricted"])
            self.assertEqual(res.matched_deny_rules, ["deny-editor-read-restricted"])

    def test_unknown_role_is_denied(self) -> None:
        res = example.evaluate_request(
            {"case_id": "unknown-role", "role": "guest", "action": "read", "resource": "public"}
        )
        self.assertEqual(res.decision, example.DECISION_DENY)
        self.assertFalse(res.allowed)
        self.assertEqual(res.reason_code, example.REASON_UNKNOWN_ROLE_DENIED)

    def test_boundary_editor_write_public_is_allowed_and_restricted_without_rule_is_denied(self) -> None:
        allow_res = example.evaluate_request(
            {"role": "editor", "action": "write", "resource": "public"}
        )
        self.assertEqual(allow_res.decision, example.DECISION_ALLOW)
        self.assertEqual(allow_res.reason_code, example.REASON_EXPLICIT_ALLOW)

        deny_res = example.evaluate_request(
            {"role": "editor", "action": "write", "resource": "restricted"}
        )
        self.assertEqual(deny_res.decision, example.DECISION_DENY)
        self.assertEqual(deny_res.reason_code, example.REASON_DEFAULT_DENY)

    def test_boundary_explicit_deny_without_allow_returns_explicit_deny(self) -> None:
        custom_policy = (
            *example.DEFAULT_POLICY_MATRIX,
            {
                "rule_id": "deny-reader-read-restricted",
                "role": "reader",
                "action": "read",
                "resource": "restricted",
                "effect": "deny",
            },
        )
        res = example.evaluate_request(
            {"role": "reader", "action": "read", "resource": "restricted"},
            custom_policy,
        )
        self.assertEqual(res.decision, example.DECISION_DENY)
        self.assertEqual(res.reason_code, example.REASON_EXPLICIT_DENY)
        self.assertEqual(res.matched_deny_rules, ["deny-reader-read-restricted"])

    def test_boundary_case_sensitivity_does_not_implicitly_allow(self) -> None:
        res = example.evaluate_request(
            {"role": "Reader", "action": "read", "resource": "public"}
        )
        self.assertEqual(res.decision, example.DECISION_DENY)
        self.assertEqual(res.reason_code, example.REASON_UNKNOWN_ROLE_DENIED)

    def test_invalid_empty_or_whitespace_or_nonstr_fields_fail_closed(self) -> None:
        malformed_cases = [
            {"role": "", "action": "read", "resource": "public"},
            {"role": "   ", "action": "read", "resource": "public"},
            {"role": " reader ", "action": "read", "resource": "public"},
            {"role": "reader", "action": "", "resource": "public"},
            {"role": "reader", "action": "read", "resource": None},
            {"role": 123, "action": "read", "resource": "public"},
        ]
        for req in malformed_cases:
            res = example.evaluate_request(req)
            self.assertEqual(res.decision, example.DECISION_DENY)
            self.assertFalse(res.allowed)
            self.assertEqual(res.reason_code, example.REASON_INVALID_REQUEST)

    def test_malformed_policy_effect_raises_value_error(self) -> None:
        bad_policy = [
            {
                "rule_id": "bad-effect",
                "role": "reader",
                "action": "read",
                "resource": "public",
                "effect": "permit",
            }
        ]
        with self.assertRaises(ValueError):
            example.evaluate_request(example.DEFAULT_REQUESTS[0], bad_policy)

    def test_non_mapping_request_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            example.evaluate_request("not-a-dict")  # type: ignore[arg-type]


class TestFreshProcessCliAndFailureExits(unittest.TestCase):
    """Runs fresh-process CLI checks and confirms nonzero exits on failures."""

    def test_cli_default_check_expected_succeeds_in_fresh_process(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--check-expected"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["lab"], "R34-T002")
        self.assertEqual(
            [item["decision"] for item in payload["results"]],
            ["ALLOW", "DENY", "DENY", "DENY", "DENY"],
        )

    def test_cli_require_allow_exits_nonzero_on_mixed_fixture(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--require-allow"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["denied"], 4)

    def test_cli_check_expected_exits_nonzero_on_deliberate_wrong_expectation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fixture_path = Path(tmpdir) / "wrong_expectation.json"
            fixture_path.write_text(
                json.dumps(
                    [
                        {
                            "case_id": "wrong-reader-write",
                            "category": "invalid",
                            "role": "reader",
                            "action": "write",
                            "resource": "public",
                            "expected_decision": "ALLOW",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(EXAMPLE_SCRIPT),
                    "--input",
                    str(fixture_path),
                    "--check-expected",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["expected_mismatches"], 1)

    def test_cli_missing_input_file_exits_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EXAMPLE_SCRIPT), "--input", "/nonexistent/r34_t002.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_deliberate_wrong_unittest_assertion_exits_nonzero(self) -> None:
        probe = (
            "import sys, unittest\n"
            f"sys.path.insert(0, {str(LAB_DIR)!r})\n"
            "import example\n"
            "class DeliberateWrongCheck(unittest.TestCase):\n"
            "    def test_wrong_decision(self):\n"
            "        res = example.evaluate_request(example.DEFAULT_REQUESTS[2])\n"
            "        self.assertEqual(res.decision, example.DECISION_ALLOW)\n"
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
