"""Control-plane service: the monitor-analyse-plan-execute loop wired together.

One run of `evaluate_cycle()` corresponds to one pass of the loop (Figure 1):
collect signals -> detect -> classify incidents -> correlate -> propose
remediation through the policy engine -> route automatic or approval path.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from app.adapters.base import ProviderAdapter
from app.adapters.sandbox import SandboxAdapter
from app.adapters.terraform_adapter import TerraformAdapter
from app.domain import (
    AuditLog, ChangeEvent, Finding, Incident, IncidentKind, IncidentStatus,
    PolicyOutcome, RemediationAction, RiskClass, Severity, TimelineEntry, utcnow)
from app.execution.orchestrator import KillSwitch, Orchestrator
from app.governance.policy_engine import PolicyEngine, PolicySettings
from app.intelligence.correlation import CorrelationEngine
from app.intelligence.drift import DriftAnalyzer
from app.intelligence.metrics import MetricDetector, severity_from_impact
from app.intelligence.security_rules import SecurityAnalyzer


# Remediation map: which catalogue action answers each incident shape.
ACTION_MAP: dict[str, str] = {
    "cpu_overload": "scale-web-tier",
    "service_failure": "restart-api",
    "security_drift": "revert-security-group",
    "configuration_drift": "apply-targeted-terraform",
    "insecure_configuration": "revert-security-group",
}

ACTION_PARAMS: dict[str, dict[str, str]] = {
    "scale-web-tier": lambda resource: {"target": "web-asg", "desired_capacity": "3"},
    "restart-api": lambda resource: {"target": resource, "service": "app"},
    "revert-security-group": lambda resource: {"target": resource},
    "apply-targeted-terraform": lambda resource: {"target": resource, "resource": resource},
}


class ControlPlane:
    def __init__(self) -> None:
        self.sandbox = SandboxAdapter()
        self.terraform = TerraformAdapter()
        self.terraform.actual_state_supplier = self.sandbox   # sandbox supplies drift states
        self.adapters: dict[str, ProviderAdapter] = {"sandbox": self.sandbox,
                                                     "terraform": self.terraform}
        self.audit = AuditLog()
        self.kill_switch = KillSwitch()
        self.policy = PolicyEngine(PolicySettings())
        self.orchestrator = Orchestrator(self.adapters, self.audit, self.kill_switch)
        self.detector = MetricDetector()
        self.security = SecurityAnalyzer()
        self.drift = DriftAnalyzer(self.terraform)
        self.correlator = CorrelationEngine(self.sandbox.discover_resources())
        self.incidents: dict[str, Incident] = {}
        self.findings: list[Finding] = []
        self.since = utcnow() - timedelta(minutes=30)
        self.audit.append("system", "control_plane_started", "control-plane")

    # -- the observation / analysis cycle ------------------------------------
    def evaluate_cycle(self) -> dict[str, Any]:
        signals = self.sandbox.collect_signals()
        events = self.sandbox.get_change_events(self.since)
        opened: list[str] = []

        evaluations = self.detector.evaluate(signals)
        for evaluation in evaluations:
            if evaluation.sustained_breach:
                incident = self._open_reliability_incident(evaluation, signals, events)
                if incident:
                    opened.append(incident.id)
                    self._propose_for(incident, "cpu_overload" if evaluation.resource_id.startswith("web")
                                      else "service_failure", signals, events)

        for finding in self.security.analyze(self.sandbox.get_actual_state()):
            self.findings = [f for f in self.findings
                             if not (f.resource_id == finding.resource_id and f.check_id == finding.check_id)]
            self.findings.append(finding)
            incident = self._open_from_finding(finding, "security", signals, events)
            if incident:
                opened.append(incident.id)
                self._propose_for(incident, "insecure_configuration", signals, events)

        for finding in self.drift.analyze(events):
            if not any(f.resource_id == finding.resource_id and f.check_id == "DRIFT-01"
                       for f in self.findings):
                self.findings.append(finding)
                incident = self._open_from_finding(finding, "drift", signals, events)
                if incident:
                    opened.append(incident.id)
                    self._propose_for(incident, "configuration_drift", signals, events)

        return {"opened": opened, "signal_count": len(signals),
                "cycle_at": utcnow().isoformat()}

    # -- incident construction ------------------------------------------------
    def _open_reliability_incident(self, evaluation, signals, events) -> Incident | None:
        existing = next((i for i in self.incidents.values()
                         if i.resource_id == evaluation.resource_id and i.kind == IncidentKind.RELIABILITY
                         and i.status not in {IncidentStatus.RESOLVED, IncidentStatus.BLOCKED}), None)
        if existing:
            return None
        criticality = next((r.criticality for r in self.correlator.resources.values()
                            if r.id == evaluation.resource_id), 3)
        breached_slo = evaluation.latest_value >= 90
        severity = severity_from_impact(criticality, breached_slo)
        hypotheses = self.correlator.correlate(evaluation.resource_id, IncidentKind.RELIABILITY,
                                               signals, events, utcnow())
        incident = Incident(
            title=f"CPU saturation on {evaluation.resource_id}",
            kind=IncidentKind.RELIABILITY, severity=severity, resource_id=evaluation.resource_id,
            summary=(f"CPU {evaluation.latest_value:.0f}% sustained over "
                     f"{self.detector.config.sustained_windows} windows; baseline "
                     f"{evaluation.baseline_mean:.0f}% (z={evaluation.z_score})."),
            hypotheses=hypotheses,
            signals=[s.describe for s in signals if s.resource_id == evaluation.resource_id][:5],
            change_event_ids=[e.id for e in events],
            timeline=[TimelineEntry(event="Sustained threshold breached; incident correlated")])
        self.incidents[incident.id] = incident
        self.audit.append("framework", "incident_opened", incident.id, detail=incident.title)
        return incident

    def _open_from_finding(self, finding: Finding, kind: str, signals, events) -> Incident | None:
        incident_kind = IncidentKind(kind)
        existing = next((i for i in self.incidents.values()
                         if i.resource_id == finding.resource_id and i.kind == incident_kind
                         and i.status not in {IncidentStatus.RESOLVED, IncidentStatus.BLOCKED}), None)
        if existing:
            existing.timeline.append(TimelineEntry(event=f"Finding still present: {finding.check_id}"))
            return None
        hypotheses = self.correlator.correlate(finding.resource_id, incident_kind,
                                               signals, events, utcnow())
        incident = Incident(
            title=f"{finding.check_id}: {finding.title} on {finding.resource_id}",
            kind=incident_kind, severity=finding.severity, resource_id=finding.resource_id,
            summary=f"{finding.detail} ({finding.benchmark_area})",
            hypotheses=hypotheses, signals=[f.check_id for f in self.findings
                                            if f.resource_id == finding.resource_id],
            change_event_ids=[e.id for e in events],
            timeline=[TimelineEntry(event=f"Analysis raised {finding.check_id}")])
        self.incidents[incident.id] = incident
        self.audit.append("framework", "incident_opened", incident.id, detail=incident.title)
        return incident

    # -- remediation proposal --------------------------------------------------
    def _propose_for(self, incident: Incident, shape: str, signals, events) -> None:
        action_id = ACTION_MAP.get(shape)
        if not action_id:
            return
        adapter_name = "sandbox"
        catalogue = {a["id"]: a for a in self.adapters[adapter_name].list_actions()}
        entry = catalogue.get(action_id)
        if entry is None:
            return
        action = RemediationAction(
            id=action_id, title=entry["title"], risk=RiskClass(entry["risk"]),
            adapter=adapter_name, reversible=entry.get("reversible", False),
            parameters=ACTION_PARAMS[action_id](incident.resource_id))
        leading = incident.hypotheses[0].score if incident.hypotheses else 0.0
        proposal = self.orchestrator.propose(incident, action, leading, self._decide)
        if proposal.decision.outcome == PolicyOutcome.REQUIRE_APPROVAL:
            incident.status = IncidentStatus.AWAITING_APPROVAL
        elif proposal.decision.outcome == PolicyOutcome.AUTO_APPROVE:
            incident.status = IncidentStatus.APPROVED
        else:
            incident.status = IncidentStatus.BLOCKED
        incident.timeline.append(TimelineEntry(
            event=f"Policy decision: {proposal.decision.outcome.value} "
                  f"({', '.join(proposal.decision.failed_checks) if proposal.decision.failed_checks else 'all checks passed'}); "
                  f"dry-run {'passed' if proposal.dry_run_passed else 'not run (blocked)'}"))
        self.audit.append("framework", "policy_decision", incident.id,
                          detail=f"{proposal.decision.outcome.value} for {action_id}")

    def _decide(self, incident: Incident, action: RemediationAction, leading_score: float):
        return self.policy.evaluate(incident.id, action, leading_score, incident.environment)

    # -- approval workflow ------------------------------------------------------
    def approve(self, incident_id: str, actor: str, comment: str) -> Incident:
        incident = self._require(incident_id)
        if incident.status != IncidentStatus.AWAITING_APPROVAL:
            raise ValueError("this incident is not awaiting approval")
        if not comment.strip():
            raise ValueError("a comment is required on every approval decision")
        incident.status = IncidentStatus.APPROVED
        incident.timeline.append(TimelineEntry(event=f"Approved by {actor}"))
        self.audit.append(actor, "approved", incident_id, detail=comment[:500])
        return incident

    def reject(self, incident_id: str, actor: str, comment: str) -> Incident:
        incident = self._require(incident_id)
        if incident.status != IncidentStatus.AWAITING_APPROVAL:
            raise ValueError("this incident is not awaiting approval")
        if not comment.strip():
            raise ValueError("a comment is required on every rejection")
        incident.status = IncidentStatus.BLOCKED
        incident.timeline.append(TimelineEntry(event=f"Rejected by {actor}"))
        self.audit.append(actor, "rejected", incident_id, detail=comment[:500])
        return incident

    def execute(self, incident_id: str, actor: str) -> dict[str, Any]:
        incident = self._require(incident_id)
        if incident.status not in {IncidentStatus.APPROVED}:
            raise ValueError("an approved remediation is required")
        verification = self.orchestrator.execute(incident, actor)
        self.policy.record_action(incident.remediation.action.parameters.get("target", incident.resource_id)
                                  if incident.remediation else incident.resource_id)
        return verification

    # -- kill switch -------------------------------------------------------------
    def set_kill_switch(self, engaged: bool, actor: str) -> None:
        self.kill_switch.engaged = engaged
        self.audit.append(actor, "kill_switch_engaged" if engaged else "kill_switch_released",
                          "execution")

    # -- queries ------------------------------------------------------------------
    def _require(self, incident_id: str) -> Incident:
        incident = self.incidents.get(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        return incident

    def overview(self) -> dict[str, Any]:
        incidents = list(self.incidents.values())
        open_states = {s.value for s in IncidentStatus if s not in {IncidentStatus.RESOLVED, IncidentStatus.BLOCKED}}
        return {
            "open_incidents": sum(i.status.value in open_states for i in incidents),
            "awaiting_approval": sum(i.status == IncidentStatus.AWAITING_APPROVAL for i in incidents),
            "open_findings": sum(f.status == "open" for f in self.findings),
            "adapters": [{"name": "sandbox", "status": "active"},
                         {"name": "terraform", "status": "active"},
                         {"name": "aws", "status": "not_configured"},
                         {"name": "prometheus", "status": "standby"}],
            "kill_switch": self.kill_switch.engaged,
            "audit_chain_valid": self.audit.verify_chain(),
        }
