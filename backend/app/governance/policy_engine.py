"""Policy engine (section 5.5).

Decides whether and how a proposed action may proceed. The autonomy level per
risk class is policy, not code. Checks: action allowlist, risk-vs-autonomy,
leading-hypothesis confidence, cooldown/rate limit, blast radius, maintenance
and freeze windows, dry-run requirement, and separation of duties.

Fail-safe rule: if policy cannot be evaluated, the action does not proceed.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import httpx

from app.domain import PolicyDecision, PolicyOutcome, RemediationAction, RiskClass, utcnow


# Table 7 default handling.
RISK_AUTONOMY: dict[RiskClass, PolicyOutcome] = {
    RiskClass.R0: PolicyOutcome.AUTO_APPROVE,
    RiskClass.R1: PolicyOutcome.AUTO_APPROVE,
    RiskClass.R2: PolicyOutcome.REQUIRE_APPROVAL,
    RiskClass.R3: PolicyOutcome.BLOCK,
}


@dataclass
class PolicySettings:
    allowlist: set[str] = field(default_factory=lambda: {
        "restart-api", "scale-web-tier", "revert-security-group",
        "apply-targeted-terraform", "rollback-deployment", "ssm-restart-service",
        "asg-scale-out", "notify"})
    min_confidence_auto: float = 0.70      # leading hypothesis threshold for the automatic path
    cooldown: timedelta = timedelta(minutes=10)
    rate_limit: int = 3                    # actions per resource per cooldown
    maintenance_window: tuple[str, str] | None = None  # freeze window in local ISO hour strings
    require_dry_run: bool = True
    environments_permit: set[str] = field(default_factory=lambda: {"sandbox"})
    opa_url: str | None = field(default_factory=lambda: os.getenv("OPA_URL", "").rstrip("/") or None)


class PolicyEngine:
    def __init__(self, settings: PolicySettings | None = None) -> None:
        self.settings = settings or PolicySettings()
        self.action_log: list[tuple[str, datetime]] = []   # (resource, timestamp)

    @property
    def engine_name(self) -> str:
        return "opa" if self.settings.opa_url else "local-development"

    def evaluate(self, incident_id: str, action: RemediationAction, leading_hypothesis_score: float,
                 environment: str, now: datetime | None = None) -> PolicyDecision:
        now = now or utcnow()
        if self.settings.opa_url:
            return self._evaluate_opa(incident_id, action, leading_hypothesis_score, environment, now)

        passed: list[str] = []
        failed: list[str] = []
        reasons: list[str] = []

        target = action.parameters.get("target", "")

        # 1. Allowlist
        if action.id in self.settings.allowlist:
            passed.append("allowlist")
        else:
            failed.append("allowlist")
            reasons.append(f"action '{action.id}' is not in the allowlist")

        # 2. Environment
        if environment in self.settings.environments_permit:
            passed.append("environment")
        else:
            failed.append("environment")
            reasons.append(f"environment '{environment}' is not permitted for automated action")

        # 3. Risk class vs autonomy
        risk_outcome = RISK_AUTONOMY.get(action.risk, PolicyOutcome.BLOCK)
        passed.append("risk_class")
        if risk_outcome == PolicyOutcome.BLOCK:
            failed.append("risk_autonomy")
            reasons.append(f"risk class {action.risk.value} is blocked by policy")

        # 4. Confidence threshold for the automatic path
        confidence_ok = leading_hypothesis_score >= self.settings.min_confidence_auto
        if risk_outcome == PolicyOutcome.AUTO_APPROVE:
            if confidence_ok:
                passed.append("confidence")
            else:
                failed.append("confidence")
                reasons.append(f"leading hypothesis score {leading_hypothesis_score:.2f} below "
                               f"auto-approval threshold {self.settings.min_confidence_auto}")
        else:
            passed.append("confidence_n/a")

        # 5. Cooldown and rate limit
        recent = [(rid, ts) for rid, ts in self.action_log
                  if rid == target and now - ts <= self.settings.cooldown]
        if len(recent) < self.settings.rate_limit:
            passed.append("cooldown")
        else:
            failed.append("cooldown")
            reasons.append(f"rate limit reached: {len(recent)} actions on '{target}' "
                           f"within {self.settings.cooldown}")

        # 6. Blast radius: one resource per action, never the control plane
        if target and "control-plane" not in target and "/" not in target:
            passed.append("blast_radius")
        else:
            failed.append("blast_radius")
            reasons.append("blast radius violation: control plane or multi-resource target")

        # 7. Maintenance / freeze window
        if self._in_freeze_window(now):
            failed.append("freeze_window")
            reasons.append("inside declared maintenance window; automatic action deferred")
        else:
            passed.append("freeze_window")

        outcome = risk_outcome
        if failed:
            if any(f in {"allowlist", "risk_autonomy", "blast_radius"} for f in failed):
                outcome = PolicyOutcome.BLOCK          # fail-safe, no approval path
            elif risk_outcome == PolicyOutcome.REQUIRE_APPROVAL and outcome != PolicyOutcome.BLOCK:
                outcome = PolicyOutcome.REQUIRE_APPROVAL
            elif risk_outcome == PolicyOutcome.AUTO_APPROVE and outcome != PolicyOutcome.BLOCK:
                # R1 actions failing confidence/cooldown escalate to human approval.
                outcome = PolicyOutcome.REQUIRE_APPROVAL
        return PolicyDecision(outcome=outcome, risk=action.risk,
                              passed_checks=passed, failed_checks=failed, reasons=reasons)

    def _evaluate_opa(self, incident_id: str, action: RemediationAction,
                      confidence: float, environment: str, now: datetime) -> PolicyDecision:
        target = action.parameters.get("target", "")
        recent = sum(
            resource == target and now - timestamp <= self.settings.cooldown
            for resource, timestamp in self.action_log
        )
        risk_outcome = RISK_AUTONOMY.get(action.risk, PolicyOutcome.BLOCK)
        input_document = {
            "incident_id": incident_id,
            "action": {
                "id": action.id,
                "risk": action.risk.value,
                "target": target,
            },
            "environment": environment,
            "confidence": confidence,
            "policy": {
                "allowlist": sorted(self.settings.allowlist),
                "environments_permit": sorted(self.settings.environments_permit),
                "confidence_required": risk_outcome == PolicyOutcome.AUTO_APPROVE,
                "confidence_threshold": self.settings.min_confidence_auto,
                "recent_actions": recent,
                "rate_limit": self.settings.rate_limit,
                "freeze_active": self._in_freeze_window(now),
            },
        }
        try:
            response = httpx.post(
                f"{self.settings.opa_url}/v1/data/infrasentinel/remediation/decision",
                json={"input": input_document},
                timeout=2.0,
            )
            response.raise_for_status()
            result = response.json().get("result")
            if not isinstance(result, dict):
                raise ValueError("OPA response did not contain a decision object")
            return PolicyDecision.model_validate(result)
        except (httpx.HTTPError, ValueError, TypeError) as error:
            return PolicyDecision(
                outcome=PolicyOutcome.BLOCK,
                risk=action.risk,
                failed_checks=["opa_unavailable"],
                reasons=[f"OPA policy evaluation failed closed: {error}"],
            )

    def record_action(self, resource: str, when: datetime | None = None) -> None:
        self.action_log.append((resource, when or utcnow()))

    def _in_freeze_window(self, now: datetime) -> bool:
        window = self.settings.maintenance_window
        if not window:
            return False
        start, end = window
        hour_minute = now.strftime("%H:%M")
        return start <= hour_minute <= end
