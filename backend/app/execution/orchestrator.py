"""Remediation orchestrator and recovery verifier (section 5.5).

Execution safeguards: dry-run before live execution, verification after every
action with rollback and escalation if objectives are not restored, a kill
switch that halts everything immediately, and idempotent execution so retried
actions do not apply twice.
"""
from __future__ import annotations

from typing import Any

from app.adapters.base import AdapterError, ProviderAdapter
from app.domain import (
    AuditLog, Incident, IncidentStatus, ProposedRemediation, RemediationAction,
    RiskClass, TimelineEntry, PolicyOutcome, utcnow)


class KillSwitch:
    """Halts all execution immediately when engaged."""

    def __init__(self) -> None:
        self.engaged = False


class Orchestrator:
    def __init__(self, adapters: dict[str, ProviderAdapter], audit: AuditLog,
                 kill_switch: KillSwitch) -> None:
        self.adapters = adapters
        self.audit = audit
        self.kill_switch = kill_switch
        self.executed_keys: set[str] = set()   # idempotency keys

    def action_catalogue(self) -> list[dict[str, Any]]:
        actions: list[dict[str, Any]] = []
        for adapter in self.adapters.values():
            for entry in adapter.list_actions():
                entry["adapter"] = adapter.name
                actions.append(entry)
        return actions

    def propose(self, incident: Incident, action: RemediationAction,
                leading_score: float, decide) -> ProposedRemediation:
        """Build a proposal: policy decision first, then a mandatory dry-run."""
        decision = decide(incident, action, leading_score)
        dry_run_passed = False
        if decision.outcome != PolicyOutcome.BLOCK:
            dry_run_passed = self._dry_run(action)
        proposal = ProposedRemediation(incident_id=incident.id, action=action,
                                       decision=decision, dry_run_passed=dry_run_passed)
        incident.remediation = proposal
        return proposal

    def _dry_run(self, action: RemediationAction) -> bool:
        adapter = self.adapters.get(action.adapter)
        if adapter is None:
            return False
        try:
            result = adapter.execute(action.id, action.parameters, dry_run=True)
            return result.get("result") in {"simulated_ok", "delegated_to_peer"}
        except AdapterError:
            return False

    def execute(self, incident: Incident, actor: str) -> dict[str, Any]:
        """Run an authorised proposal live, then verify recovery."""
        proposal = incident.remediation
        if proposal is None:
            raise ValueError("no proposed remediation on this incident")
        if self.kill_switch.engaged:
            self.audit.append(actor, "execution_blocked_by_kill_switch", incident.id)
            raise PermissionError("execution is halted by the kill switch")
        if proposal.decision.outcome == PolicyOutcome.BLOCK:
            raise PermissionError("policy blocks this action")
        if not proposal.dry_run_passed:
            raise PermissionError("dry-run must pass before live execution")

        key = f"{incident.id}:{proposal.action.id}"
        if key in self.executed_keys:
            raise ValueError("this action has already been executed (idempotency)")

        adapter = self.adapters.get(proposal.action.adapter)
        if adapter is None:
            raise ValueError(f"adapter '{proposal.action.adapter}' unavailable")

        incident.status = IncidentStatus.REMEDIATING
        incident.timeline.append(TimelineEntry(event=f"Executing {proposal.action.id}"))
        self.audit.append(actor, "action_executing", incident.id,
                          detail=f"{proposal.action.id} dry_run={proposal.dry_run_passed}")
        try:
            result = adapter.execute(proposal.action.id, proposal.action.parameters, dry_run=False)
            self.executed_keys.add(key)
        except AdapterError as error:
            self._escalate(incident, f"execution failed: {error}", actor)
            raise

        verification = adapter.verify(proposal.action.parameters.get("target", incident.resource_id))
        recovered = bool(verification.get("recovered"))
        incident.verification_result = str(verification)
        if recovered:
            incident.status = IncidentStatus.RESOLVED
            incident.timeline.append(TimelineEntry(event=f"Recovery verified: {verification}"))
            self.audit.append(actor, "recovery_verified", incident.id, detail=str(verification))
        else:
            self._rollback_and_escalate(incident, proposal.action, verification, actor)
        if proposal.action.parameters.get("target"):
            self._record_rate_limit(proposal.action.parameters["target"])
        return verification

    def _rollback_and_escalate(self, incident: Incident, action: RemediationAction,
                               verification: dict[str, Any], actor: str) -> None:
        if action.rollback_action_id:
            rollback = RemediationAction(id=action.rollback_action_id, title=f"Rollback of {action.id}",
                                         risk=RiskClass.R1, adapter=action.adapter,
                                         parameters=action.parameters)
            try:
                self.adapters[action.adapter].execute(rollback.id, rollback.parameters, dry_run=False)
                incident.timeline.append(TimelineEntry(event=f"Rollback {rollback.id} executed"))
            except AdapterError as error:
                incident.timeline.append(TimelineEntry(event=f"Rollback failed: {error}"))
        self._escalate(incident, f"objectives not restored: {verification}", actor)

    def _escalate(self, incident: Incident, reason: str, actor: str) -> None:
        incident.status = IncidentStatus.ESCALATED
        incident.timeline.append(TimelineEntry(event=f"Escalated to human: {reason}"))
        self.audit.append(actor, "escalated", incident.id, detail=reason)

    def _record_rate_limit(self, resource: str) -> None:
        # The policy engine records its own action log; keep it decoupled here.
        return
