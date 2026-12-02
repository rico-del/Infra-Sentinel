"""InfraSentinel domain model.

Types, severities, risk classes and the signal schema come from the project
proposal (Chapters 4 and 5): incident classification by type and severity,
the risk-classed remediation catalogue (Table 7) and the normalised signal
schema produced by the adapters (section 5.2, Ingestion and Storage Layer).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IncidentKind(str, Enum):
    RELIABILITY = "reliability"
    SECURITY = "security"
    DRIFT = "drift"
    DEPLOYMENT = "deployment"


class Severity(str, Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class IncidentStatus(str, Enum):
    """Incident lifecycle state machine (Figure 8)."""
    DETECTED = "detected"
    INVESTIGATING = "investigating"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REMEDIATING = "remediating"
    RESOLVED = "resolved"
    ESCALATED = "escalated"
    BLOCKED = "blocked"


class RiskClass(str, Enum):
    """Remediation action catalogue risk classes (Table 7)."""
    R0 = "R0"  # observe / notify - always allowed
    R1 = "R1"  # low risk, reversible - auto-approved if policy passes
    R2 = "R2"  # medium risk - human approval required
    R3 = "R3"  # high risk - blocked, manual handling only


class PolicyOutcome(str, Enum):
    AUTO_APPROVE = "auto_approve"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"


class Resource(BaseModel):
    """A node in the inventory / dependency graph (adapter discover_resources)."""
    id: str
    kind: str
    environment: str = "sandbox"
    provider: str = "sandbox"
    depends_on: list[str] = Field(default_factory=list)
    criticality: int = Field(default=2, ge=1, le=4)
    tags: dict[str, str] = Field(default_factory=dict)


class Signal(BaseModel):
    """Normalised observation emitted by an adapter's collect_signals().

    kind: metric | log | health | config. Every signal carries the resource
    id and provider timestamp so the correlation engine can align it with
    change events on the resource-dependency graph.
    """
    id: str = Field(default_factory=lambda: str(uuid4()))
    kind: str
    resource_id: str
    provider: str = "sandbox"
    timestamp: datetime = Field(default_factory=utcnow)
    name: str
    value: float = 0.0
    unit: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)

    @property
    def describe(self) -> str:
        base = f"{self.kind}/{self.name}={self.value}{self.unit} on {self.resource_id}"
        return f"{base} ({', '.join(f'{k}={v}' for k, v in self.attributes.items())})" if self.attributes else base


class ChangeEvent(BaseModel):
    """Deployment, Terraform apply or console change (adapter get_change_events)."""
    id: str = Field(default_factory=lambda: str(uuid4()))
    source: str                     # deployment | terraform_apply | console | cloudtrail
    resource_id: str
    actor: str = "unknown"
    timestamp: datetime = Field(default_factory=utcnow)
    summary: str


class Finding(BaseModel):
    """Output of the security (Appendix B) or drift analysis modules."""
    id: str = Field(default_factory=lambda: str(uuid4()))
    check_id: str                   # SEC-01..SEC-10, or DRIFT-xx
    category: str                   # security | drift
    benchmark_area: str = ""
    resource_id: str
    environment: str = "sandbox"
    severity: Severity
    title: str
    detail: str
    recommendation: str = "Review the affected resource and apply the approved configuration baseline."
    status: str = "open"            # open | suppressed | resolved
    detected_at: datetime = Field(default_factory=utcnow)


class Hypothesis(BaseModel):
    """Ranked root-cause hypothesis with the evidence behind it (section 5.4)."""
    cause: str
    score: float = Field(ge=0, le=1)
    evidence: list[str] = Field(default_factory=list)
    causal_event_id: Optional[str] = None


class RemediationAction(BaseModel):
    """A catalogue entry (Table 7) instantiated for a specific resource."""
    id: str
    title: str
    risk: RiskClass
    adapter: str = "sandbox"
    parameters: dict[str, str] = Field(default_factory=dict)
    reversible: bool = False
    rollback_action_id: Optional[str] = None


class PolicyDecision(BaseModel):
    """Result of evaluating a proposed action through the policy checks."""
    outcome: PolicyOutcome
    risk: RiskClass
    passed_checks: list[str] = Field(default_factory=list)
    failed_checks: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


class ProposedRemediation(BaseModel):
    incident_id: str
    action: RemediationAction
    decision: PolicyDecision
    dry_run_passed: bool = False


class TimelineEntry(BaseModel):
    timestamp: datetime = Field(default_factory=utcnow)
    event: str


class Incident(BaseModel):
    id: str = Field(default_factory=lambda: f"inc-{uuid4().hex[:8]}")
    title: str
    kind: IncidentKind
    severity: Severity
    status: IncidentStatus = IncidentStatus.DETECTED
    resource_id: str
    environment: str = "sandbox"
    detected_at: datetime = Field(default_factory=utcnow)
    summary: str
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)
    change_event_ids: list[str] = Field(default_factory=list)
    remediation: Optional[ProposedRemediation] = None
    timeline: list[TimelineEntry] = Field(default_factory=list)
    verification_result: Optional[str] = None


class AuditEvent(BaseModel):
    """Hash-chained audit record - tampering is detectable (section 5.5)."""
    id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=utcnow)
    actor: str
    event: str
    target: str
    detail: str = ""
    previous_hash: str
    hash: str


class ExperimentRun(BaseModel):
    """Observed outcomes from one actual InfraSentinel sandbox run."""
    id: str = Field(default_factory=lambda: f"run-{uuid4().hex[:12]}")
    scenario: str
    arm: str = "C"
    target: str
    started_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime = Field(default_factory=utcnow)
    status: str = "completed"
    evaluation_cycles: int = Field(ge=1, le=10)
    signal_count: int = 0
    opened_incident_ids: list[str] = Field(default_factory=list)
    detection_latency_seconds: float | None = None
    recovery_latency_seconds: float | None = None
    result_summary: str


class AuditLog:
    """Append-only hash chain. Each record commits to the previous hash."""

    def __init__(self) -> None:
        self.records: list[AuditEvent] = []

    def append(self, actor: str, event: str, target: str, detail: str = "") -> AuditEvent:
        previous = self.records[-1].hash if self.records else "GENESIS"
        timestamp = utcnow()
        raw = f"{previous}|{timestamp.isoformat()}|{actor}|{event}|{target}|{detail}"
        record = AuditEvent(
            actor=actor, event=event, target=target, detail=detail,
            previous_hash=previous, timestamp=timestamp,
            hash=hashlib.sha256(raw.encode()).hexdigest(),
        )
        self.records.append(record)
        return record

    def verify_chain(self) -> bool:
        previous = "GENESIS"
        for record in self.records:
            raw = (f"{previous}|{record.timestamp.isoformat()}|{record.actor}|"
                   f"{record.event}|{record.target}|{record.detail}")
            if record.previous_hash != previous or record.hash != hashlib.sha256(raw.encode()).hexdigest():
                return False
            previous = record.hash
        return True


def within_window(event_ts: datetime, incident_ts: datetime, minutes: int) -> bool:
    """Temporal proximity helper used by the correlation engine."""
    return abs(event_ts - incident_ts) <= timedelta(minutes=minutes)
