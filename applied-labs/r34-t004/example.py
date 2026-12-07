"""R34-T004: Local capability negotiation, pre-dispatch gating, and state-trace invariants.

Local contract fixture for 3.2 Networking zero trust architecture.md. Models
peer capability discovery, set intersection, pre-dispatch feature gating, an
intermediate state snapshot after every step, and invariant checks linking
the intermediate state trace to the final output. Simulation only; does not
implement network sockets, TLS/E2E encryption, ZTNA/SASE, or MCP transport.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any, Callable, Iterable, Mapping, Sequence

SIMULATION_MODE = "local_simulation_capability_negotiation"
LESSON_ITEM = "3.2 Networking zero trust architecture.md"
LIMITATIONS = (
    "Local deterministic state-machine fixture using Python's standard library only. "
    "Simulates capability discovery, set intersection, and pre-dispatch gating in memory. "
    "Does not implement network segmentation, VLANs, TLS/E2E encryption, SASE/ZTNA "
    "gateways, MCP transport, or live remote tool execution."
)

PHASE_INIT = "INIT"
PHASE_DISCOVERED = "DISCOVERED"
PHASE_NEGOTIATED = "NEGOTIATED"

DECISION_ALLOW = "ALLOW"
DECISION_REJECT = "REJECT"

REASON_NEGOTIATED = "CAPABILITY_NEGOTIATED"
REASON_NOT_NEGOTIATED = "CAPABILITY_NOT_NEGOTIATED"
REASON_SESSION_NOT_NEGOTIATED = "SESSION_NOT_NEGOTIATED"
REASON_INVALID_CAPABILITY = "INVALID_CAPABILITY"

DEFAULT_SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "scenario_id": "baseline-tools-and-rejected-resources",
        "category": "normal_and_rejection",
        "client_capabilities": ["tools", "resources"],
        "server_capabilities": ["tools", "prompts"],
        "skip_negotiate": False,
        "invocations": ["tools", "resources", "prompts"],
    },
    {
        "scenario_id": "boundary-disjoint-sets",
        "category": "boundary",
        "client_capabilities": ["resources"],
        "server_capabilities": ["prompts"],
        "skip_negotiate": False,
        "invocations": ["resources"],
    },
    {
        "scenario_id": "failure-invoke-before-negotiate",
        "category": "failure",
        "client_capabilities": ["tools", "resources"],
        "server_capabilities": ["tools", "prompts"],
        "skip_negotiate": True,
        "invocations": ["tools"],
    },
)


@dataclass(frozen=True)
class StateSnapshot:
    """Immutable intermediate session state recorded after each protocol step."""

    step_index: int
    action: str
    phase: str
    client_capabilities: list[str]
    server_capabilities: list[str]
    negotiated_capabilities: list[str]
    active_gate: str
    dispatch_count: int
    requested_capability: str | None
    last_decision: str | None
    last_reason_code: str | None
    last_dispatched: bool


@dataclass(frozen=True)
class InvocationOutcome:
    """Structured outcome for a single capability invocation attempt."""

    requested_capability: str | None
    decision: str
    dispatched: bool
    reason_code: str
    allowed_set_at_step: list[str]
    detail: str


def _normalize_capability_set(raw_caps: Iterable[Any], *, role: str) -> list[str]:
    if isinstance(raw_caps, (str, bytes)) or not isinstance(raw_caps, Iterable):
        raise TypeError(f"{role} capabilities must be an iterable of non-empty strings.")
    cleaned: set[str] = set()
    for item in raw_caps:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{role} capability entry must be a non-empty string.")
        cleaned.add(item.strip())
    return sorted(cleaned)


class NegotiationSession:
    """Tracks capability discovery, intersection, gating, and intermediate state trace."""

    def __init__(
        self,
        *,
        dispatch_handler: Callable[[str], Any] | None = None,
    ) -> None:
        self._dispatch_handler = dispatch_handler
        self.phase: str = PHASE_INIT
        self.client_capabilities: list[str] = []
        self.server_capabilities: list[str] = []
        self.negotiated_capabilities: list[str] = []
        self.dispatch_count: int = 0
        self.dispatched_log: list[str] = []
        self.trace: list[StateSnapshot] = []
        self._record_step(
            action="init",
            requested_capability=None,
            last_decision=None,
            last_reason_code=None,
            last_dispatched=False,
        )

    def _active_gate(self) -> str:
        if self.phase != PHASE_NEGOTIATED:
            return "CLOSED"
        return "OPEN" if self.negotiated_capabilities else "CLOSED_EMPTY_INTERSECTION"

    def _record_step(
        self,
        *,
        action: str,
        requested_capability: str | None,
        last_decision: str | None,
        last_reason_code: str | None,
        last_dispatched: bool,
    ) -> StateSnapshot:
        snap = StateSnapshot(
            step_index=len(self.trace),
            action=action,
            phase=self.phase,
            client_capabilities=list(self.client_capabilities),
            server_capabilities=list(self.server_capabilities),
            negotiated_capabilities=list(self.negotiated_capabilities),
            active_gate=self._active_gate(),
            dispatch_count=self.dispatch_count,
            requested_capability=requested_capability,
            last_decision=last_decision,
            last_reason_code=last_reason_code,
            last_dispatched=last_dispatched,
        )
        self.trace.append(snap)
        return snap

    def discover(
        self,
        client_caps: Iterable[str],
        server_caps: Iterable[str],
    ) -> StateSnapshot:
        """Record peer capability declarations prior to set intersection."""
        if self.phase != PHASE_INIT:
            raise RuntimeError(f"discover() requires phase {PHASE_INIT}, got {self.phase}.")
        self.client_capabilities = _normalize_capability_set(client_caps, role="client")
        self.server_capabilities = _normalize_capability_set(server_caps, role="server")
        self.phase = PHASE_DISCOVERED
        return self._record_step(
            action="discover",
            requested_capability=None,
            last_decision=PHASE_DISCOVERED,
            last_reason_code=None,
            last_dispatched=False,
        )

    def negotiate(self) -> StateSnapshot:
        """Intersect discovered client and server capabilities into the active gate."""
        if self.phase != PHASE_DISCOVERED:
            raise RuntimeError(f"negotiate() requires phase {PHASE_DISCOVERED}, got {self.phase}.")
        self.negotiated_capabilities = sorted(
            set(self.client_capabilities) & set(self.server_capabilities)
        )
        self.phase = PHASE_NEGOTIATED
        return self._record_step(
            action="negotiate",
            requested_capability=None,
            last_decision=PHASE_NEGOTIATED,
            last_reason_code=None,
            last_dispatched=False,
        )

    def invoke(self, capability: Any) -> InvocationOutcome:
        """Gate a capability invocation against the negotiated intersection before dispatch."""
        allowed_snapshot = list(self.negotiated_capabilities)

        if not isinstance(capability, str) or not capability.strip():
            req_val = capability if isinstance(capability, str) else None
            self._record_step(
                action="invoke",
                requested_capability=req_val,
                last_decision=DECISION_REJECT,
                last_reason_code=REASON_INVALID_CAPABILITY,
                last_dispatched=False,
            )
            return InvocationOutcome(
                requested_capability=req_val,
                decision=DECISION_REJECT,
                dispatched=False,
                reason_code=REASON_INVALID_CAPABILITY,
                allowed_set_at_step=allowed_snapshot,
                detail="Rejected before dispatch: capability name must be a non-empty string.",
            )

        cap = capability.strip()
        if self.phase != PHASE_NEGOTIATED:
            self._record_step(
                action=f"invoke:{cap}",
                requested_capability=cap,
                last_decision=DECISION_REJECT,
                last_reason_code=REASON_SESSION_NOT_NEGOTIATED,
                last_dispatched=False,
            )
            return InvocationOutcome(
                requested_capability=cap,
                decision=DECISION_REJECT,
                dispatched=False,
                reason_code=REASON_SESSION_NOT_NEGOTIATED,
                allowed_set_at_step=allowed_snapshot,
                detail=f"Rejected before dispatch: session phase is {self.phase}, not {PHASE_NEGOTIATED}.",
            )

        if cap not in self.negotiated_capabilities:
            self._record_step(
                action=f"invoke:{cap}",
                requested_capability=cap,
                last_decision=DECISION_REJECT,
                last_reason_code=REASON_NOT_NEGOTIATED,
                last_dispatched=False,
            )
            return InvocationOutcome(
                requested_capability=cap,
                decision=DECISION_REJECT,
                dispatched=False,
                reason_code=REASON_NOT_NEGOTIATED,
                allowed_set_at_step=allowed_snapshot,
                detail=(
                    f"Rejected before dispatch: capability '{cap}' is not in negotiated set "
                    f"{allowed_snapshot}."
                ),
            )

        if self._dispatch_handler is not None:
            self._dispatch_handler(cap)
        self.dispatch_count += 1
        self.dispatched_log.append(cap)
        self._record_step(
            action=f"invoke:{cap}",
            requested_capability=cap,
            last_decision=DECISION_ALLOW,
            last_reason_code=REASON_NEGOTIATED,
            last_dispatched=True,
        )
        return InvocationOutcome(
            requested_capability=cap,
            decision=DECISION_ALLOW,
            dispatched=True,
            reason_code=REASON_NEGOTIATED,
            allowed_set_at_step=allowed_snapshot,
            detail=f"Dispatched '{cap}': capability is in negotiated set {allowed_snapshot}.",
        )


def verify_state_invariants(
    trace: Sequence[Mapping[str, Any]],
    final_output: Mapping[str, Any],
) -> list[str]:
    """Check invariants connecting intermediate trace snapshots to the final output."""
    violations: list[str] = []
    if not trace:
        return ["State trace is empty; expected at least the INIT snapshot."]

    first = trace[0]
    if first.get("step_index") != 0 or first.get("phase") != PHASE_INIT:
        violations.append("Initial snapshot must be step_index=0 with phase=INIT.")
    if first.get("dispatch_count") != 0 or first.get("negotiated_capabilities") != []:
        violations.append("Initial snapshot must start with dispatch_count=0 and empty negotiated set.")

    invocation_snaps: list[Mapping[str, Any]] = []
    saw_negotiated = False

    for idx, snap in enumerate(trace):
        if snap.get("step_index") != idx:
            violations.append(f"Step index gap/mismatch at position {idx}: got {snap.get('step_index')}.")

        phase = snap.get("phase")
        client_caps = snap.get("client_capabilities", [])
        server_caps = snap.get("server_capabilities", [])
        negotiated = snap.get("negotiated_capabilities", [])

        if phase == PHASE_NEGOTIATED:
            saw_negotiated = True
            expected_intersection = sorted(set(client_caps) & set(server_caps))
            if negotiated != expected_intersection:
                violations.append(
                    f"Step {idx} intersection invariant failed: got {negotiated}, expected {expected_intersection}."
                )
        else:
            if saw_negotiated:
                violations.append(f"Step {idx} regressed from NEGOTIATED back to {phase}.")
            if negotiated:
                violations.append(f"Step {idx} has non-empty negotiated set {negotiated} before negotiation.")

        if idx > 0:
            prev = trace[idx - 1]
            prev_count = int(prev.get("dispatch_count", 0))
            curr_count = int(snap.get("dispatch_count", 0))
            action = str(snap.get("action", ""))
            if action.startswith("invoke"):
                invocation_snaps.append(snap)
                req = snap.get("requested_capability")
                allowed_before = prev.get("negotiated_capabilities", [])
                should_dispatch = (
                    prev.get("phase") == PHASE_NEGOTIATED
                    and isinstance(req, str)
                    and req in allowed_before
                )
                if bool(snap.get("last_dispatched")) != should_dispatch:
                    violations.append(
                        f"Step {idx} gating invariant failed for '{req}': "
                        f"last_dispatched={snap.get('last_dispatched')} expected={should_dispatch}."
                    )
                expected_count = prev_count + (1 if should_dispatch else 0)
                if curr_count != expected_count:
                    violations.append(
                        f"Step {idx} dispatch_count invariant failed: got {curr_count}, expected {expected_count}."
                    )
            elif curr_count != prev_count or snap.get("last_dispatched"):
                violations.append(f"Non-invocation step {idx} ({action}) altered dispatch state.")

    last_snap = trace[-1]
    if final_output.get("negotiated_capabilities") != last_snap.get("negotiated_capabilities"):
        violations.append(
            "Final output negotiated_capabilities disagrees with final trace snapshot."
        )
    if final_output.get("dispatched_capabilities_count") != last_snap.get("dispatch_count"):
        violations.append(
            "Final output dispatched_capabilities_count disagrees with final trace snapshot."
        )

    outcomes = final_output.get("invocations", [])
    if len(outcomes) != len(invocation_snaps):
        violations.append(
            f"Final output invocation count ({len(outcomes)}) != trace invocation count ({len(invocation_snaps)})."
        )
    else:
        for pos, (outcome, snap) in enumerate(zip(outcomes, invocation_snaps)):
            if (
                outcome.get("requested_capability") != snap.get("requested_capability")
                or outcome.get("decision") != snap.get("last_decision")
                or outcome.get("dispatched") != snap.get("last_dispatched")
                or outcome.get("reason_code") != snap.get("last_reason_code")
            ):
                violations.append(
                    f"Invocation {pos} final output disagrees with trace step {snap.get('step_index')}."
                )

    return violations


def run_scenario(
    raw_scenario: Mapping[str, Any],
    *,
    dispatch_handler: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Execute one negotiation scenario, record its trace, and verify invariants."""
    if not isinstance(raw_scenario, Mapping):
        raise TypeError("Scenario entry must be a mapping/object.")

    scenario_id = str(raw_scenario.get("scenario_id") or "unnamed-scenario")
    category = str(raw_scenario.get("category") or "custom")
    client_caps = raw_scenario.get("client_capabilities", [])
    server_caps = raw_scenario.get("server_capabilities", [])
    skip_negotiate = bool(raw_scenario.get("skip_negotiate", False))
    invocations = raw_scenario.get("invocations", [])
    if isinstance(invocations, (str, bytes)) or not isinstance(invocations, Sequence):
        raise TypeError("Scenario 'invocations' must be a sequence of capability names.")

    session = NegotiationSession(dispatch_handler=dispatch_handler)
    session.discover(client_caps, server_caps)
    if not skip_negotiate:
        session.negotiate()

    outcomes = [asdict(session.invoke(cap)) for cap in invocations]
    trace_dicts = [asdict(snap) for snap in session.trace]

    final_output = {
        "final_phase": session.phase,
        "negotiated_capabilities": list(session.negotiated_capabilities),
        "dispatched_log": list(session.dispatched_log),
        "dispatched_capabilities_count": session.dispatch_count,
        "allowed_invocations": sum(1 for item in outcomes if item["decision"] == DECISION_ALLOW),
        "rejected_before_dispatch": sum(1 for item in outcomes if item["decision"] == DECISION_REJECT),
        "invocations": outcomes,
    }
    violations = verify_state_invariants(trace_dicts, final_output)

    return {
        "scenario_id": scenario_id,
        "category": category,
        "inputs": {
            "client_capabilities": list(session.client_capabilities),
            "server_capabilities": list(session.server_capabilities),
            "skip_negotiate": skip_negotiate,
            "invocations": list(invocations),
        },
        "state_trace": trace_dicts,
        "final_output": final_output,
        "invariants_passed": len(violations) == 0,
        "invariant_violations": violations,
    }


def evaluate_scenarios(scenarios: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Evaluate a sequence of negotiation scenarios and aggregate trace/invariant metrics."""
    if not isinstance(scenarios, Sequence) or isinstance(scenarios, (str, bytes)):
        raise TypeError("Scenarios input must be a sequence of scenario objects.")

    results = [run_scenario(item) for item in scenarios]
    total_invocations = sum(len(r["final_output"]["invocations"]) for r in results)
    total_allowed = sum(r["final_output"]["allowed_invocations"] for r in results)
    total_rejected = sum(r["final_output"]["rejected_before_dispatch"] for r in results)
    invariants_failed = sum(1 for r in results if not r["invariants_passed"])

    return {
        "lab": "R34-T004",
        "lesson_item": LESSON_ITEM,
        "mode": SIMULATION_MODE,
        "external_services": "none",
        "limitations": LIMITATIONS,
        "summary": {
            "scenarios_total": len(results),
            "invariants_passed": len(results) - invariants_failed,
            "invariants_failed": invariants_failed,
            "invocations_total": total_invocations,
            "invocations_allowed": total_allowed,
            "invocations_rejected_before_dispatch": total_rejected,
        },
        "results": results,
    }


def load_scenarios_from_file(path: Path) -> list[Mapping[str, Any]]:
    """Load scenarios from a JSON array or {'scenarios': [...]} object."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, Mapping) and "scenarios" in payload:
        payload = payload["scenarios"]
    if not isinstance(payload, list):
        raise ValueError("Input JSON must be a list of scenario objects or {'scenarios': [...]}.")
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Local capability negotiation, pre-dispatch gating, and state-trace invariant "
            "checker for R34-T004 (simulation only; no network or MCP transport)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional JSON file with scenarios (defaults to built-in 3-scenario fixture).",
    )
    parser.add_argument(
        "--check-invariants",
        action="store_true",
        help="Exit non-zero (1) if any intermediate-state/output invariant fails.",
    )
    parser.add_argument(
        "--require-all-allowed",
        action="store_true",
        help="Exit non-zero (1) if any capability invocation is rejected before dispatch.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        scenarios: Sequence[Mapping[str, Any]] = (
            load_scenarios_from_file(args.input) if args.input is not None else DEFAULT_SCENARIOS
        )
        report = evaluate_scenarios(scenarios)
    except (OSError, ValueError, TypeError, RuntimeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    if args.check_invariants and report["summary"]["invariants_failed"] > 0:
        return 1
    if args.require_all_allowed and report["summary"]["invocations_rejected_before_dispatch"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
