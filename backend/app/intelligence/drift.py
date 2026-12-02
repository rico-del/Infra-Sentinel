"""Drift analysis (section 5.4).

Compares declared (Terraform) and observed state, links each difference to the
corresponding change event where available, and emits drift findings. The
terraform adapter supplies the resource-level diff either from a refresh-only
plan or from state dictionaries in sandbox mode.
"""
from __future__ import annotations

from datetime import timedelta

from app.adapters.terraform_adapter import TerraformAdapter, _diff_states
from app.domain import ChangeEvent, Finding, Severity, utcnow


class DriftAnalyzer:
    def __init__(self, terraform: TerraformAdapter) -> None:
        self.terraform = terraform

    def analyze(self, change_events: list[ChangeEvent]) -> list[Finding]:
        desired = self.terraform.get_desired_state() if self.terraform.working_dir else None
        supplier = self.terraform.actual_state_supplier
        if supplier is not None:
            diffs = _diff_states(supplier.get_desired_state(), supplier.get_actual_state())
        elif desired is not None:
            diffs = self.terraform.plan_diff()
        else:
            return []
        findings: list[Finding] = []
        for diff in diffs:
            resource_id = diff["address"]
            linked = self._link_change(resource_id, change_events)
            detail = f"declared and observed state differ ({diff['action']})"
            if linked:
                detail += f"; linked to change event: {linked.summary}"
            findings.append(Finding(
                check_id="DRIFT-01", category="drift", benchmark_area="Infrastructure as Code",
                resource_id=resource_id, severity=Severity.P2, title="Configuration drift",
                detail=detail,
                recommendation="Review the Terraform plan and reconcile the resource with its approved declared state."))
        return findings

    @staticmethod
    def _link_change(resource_id: str, events: list[ChangeEvent]) -> ChangeEvent | None:
        """Link the drift to the most recent change event for the same resource
        within the correlation window, per section 5.4."""
        cutoff = utcnow() - timedelta(days=1)
        recent = [e for e in events if e.resource_id == resource_id and e.timestamp > cutoff]
        return recent[-1] if recent else None
