"""Sandbox adapter: deterministic, scriptable test environment.

The proposal's vertical-slice rule ("demonstrate one scenario end to end
before widening") needs an environment where experiments E1-E6 can be driven
without AWS credentials. The sandbox holds an in-memory infrastructure model
with three tiers (web, app, data) and scripted faults, so the full loop -
adapters -> ingestion -> detection -> correlation -> policy -> execution ->
verification - runs against the same code paths an AWS adapter would use.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from app.adapters.base import AdapterError, ProviderAdapter
from app.domain import ChangeEvent, Resource, Signal


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SandboxAdapter(ProviderAdapter):
    name = "sandbox"

    RESOURCE_GRAPH = [
        Resource(id="web-asg", kind="asg", depends_on=[], criticality=1, tags={"tier": "web"}),
        Resource(id="web-01", kind="instance", depends_on=["web-asg"], criticality=1, tags={"tier": "web"}),
        Resource(id="web-02", kind="instance", depends_on=["web-asg"], criticality=1, tags={"tier": "web"}),
        Resource(id="api-01", kind="service", depends_on=["web-01", "web-02"], criticality=1, tags={"tier": "app"}),
        Resource(id="sg-web-public", kind="security_group", depends_on=["web-01", "web-02"], criticality=2,
                 tags={"tier": "web"}),
        Resource(id="db-01", kind="instance", depends_on=["api-01"], criticality=2, tags={"tier": "data"}),
        Resource(id="vol-data", kind="volume", depends_on=["db-01"], criticality=2),
    ]

    def __init__(self) -> None:
        # Live environment state, mutated only through execute() or inject_fault().
        self.cpu_load: dict[str, float] = {r.id: 12.0 for r in self.RESOURCE_GRAPH if r.kind == "instance"}
        self.cpu_load["web-01"] = 34.0
        self.healthy: dict[str, bool] = {r.id: True for r in self.RESOURCE_GRAPH}
        self.desired_state: dict[str, Any] = {
            "sg-web-public": {"ingress": [{"port": 22, "cidr": "10.0.0.0/8"}, {"port": 443, "cidr": "0.0.0.0/0"}],
                              "egress": [{"port": "all", "cidr": "0.0.0.0/0"}]},
            "vol-data": {"encrypted": True},
            "db-01": {"instance_metadata": "v2_required", "service_port_cidrs": ["10.0.0.0/8"]},
            "web-asg": {"desired_capacity": 2},
        }
        self.actual_state: dict[str, Any] = {
            "sg-web-public": {"ingress": [{"port": 22, "cidr": "10.0.0.0/8"}, {"port": 443, "cidr": "0.0.0.0/0"}],
                              "egress": [{"port": "all", "cidr": "0.0.0.0/0"}]},
            "vol-data": {"encrypted": False},
            "db-01": {"instance_metadata": "v2_optional", "service_port_cidrs": ["0.0.0.0/0"]},
            "web-asg": {"desired_capacity": 2},
        }
        self.change_events: list[ChangeEvent] = []
        self.actions_run: list[dict[str, Any]] = []
        # Baseline metric history per resource: (metric -> list of observations)
        self.history: dict[str, dict[str, list[float]]] = {}
        for rid in self.cpu_load:
            self.history[rid] = {"cpu": [11.0, 12.5, 10.8, 13.2, 12.0, 11.5]}

    # -- inventory / topology ------------------------------------------------
    def discover_resources(self) -> list[Resource]:
        return list(self.RESOURCE_GRAPH)

    # -- signal collection ---------------------------------------------------
    def collect_signals(self, window_minutes: int = 15) -> list[Signal]:
        signals: list[Signal] = []
        for rid, load in self.cpu_load.items():
            history = self.history.setdefault(rid, {"cpu": []})["cpu"]
            history.append(load)
            self.history[rid]["cpu"] = history[-20:]
            signals.append(Signal(kind="metric", resource_id=rid, name="cpu_utilization",
                                  value=load, unit="percent", provider=self.name))
            signals.append(Signal(kind="health", resource_id=rid, name="health_check",
                                  value=1.0 if self.healthy[rid] else 0.0))
        signals.append(Signal(kind="log", resource_id="api-01", name="application_log",
                              value=0, attributes={"level": "ERROR" if not self.healthy["api-01"] else "INFO",
                                                   "message": "process exit detected" if not self.healthy["api-01"]
                                                            else "steady state"}))
        return signals

    # -- change events -------------------------------------------------------
    def get_change_events(self, since: datetime) -> list[ChangeEvent]:
        return [event for event in self.change_events if event.timestamp >= since]

    # -- drift inputs --------------------------------------------------------
    def get_desired_state(self) -> dict[str, Any]:
        return self.desired_state

    def get_actual_state(self) -> dict[str, Any]:
        return self.actual_state

    # -- remediation catalogue ------------------------------------------------
    def list_actions(self) -> list[dict[str, Any]]:
        return [
            {"id": "restart-api", "title": "Restart API service", "risk": "R1", "reversible": True,
             "targets": ["api-01"]},
            {"id": "scale-web-tier", "title": "Scale web tier out by one instance", "risk": "R2",
             "reversible": True, "targets": ["web-asg"]},
            {"id": "revert-security-group", "title": "Revert out-of-band security group change", "risk": "R2",
             "reversible": True, "targets": ["sg-web-public"]},
            {"id": "apply-targeted-terraform", "title": "Apply targeted Terraform correction", "risk": "R2",
             "reversible": True, "targets": ["*"]},
            {"id": "rollback-deployment", "title": "Roll back deployment to previous image", "risk": "R2",
             "reversible": True, "targets": ["api-01"]},
            {"id": "terminate-instance", "title": "Terminate instance", "risk": "R3", "reversible": False,
             "targets": ["*"]},
        ]

    # -- execution -----------------------------------------------------------
    def execute(self, action_id: str, params: dict[str, str], dry_run: bool) -> dict[str, Any]:
        record: dict[str, Any] = {"action": action_id, "params": params, "dry_run": dry_run,
                                  "at": _now().isoformat()}
        target = params.get("target", "")
        if target not in {r.id for r in self.RESOURCE_GRAPH} and target != "web-asg":
            raise AdapterError(f"unknown target resource {target!r}")
        if dry_run:
            record["result"] = "simulated_ok"
        elif action_id == "restart-api":
            self.healthy["api-01"] = True
            self.cpu_load["api-01"] = 22.0
            record["result"] = "service_restarted"
        elif action_id == "scale-web-tier":
            self.desired_state["web-asg"]["desired_capacity"] += 1
            self.actual_state["web-asg"]["desired_capacity"] += 1
            self.cpu_load["web-01"] *= 0.6
            self.cpu_load["web-02"] *= 0.6
            record["result"] = "capacity_scaled"
        elif action_id == "revert-security-group":
            self.actual_state["sg-web-public"] = dict(self.desired_state["sg-web-public"])
            record["result"] = "security_group_reverted"
        elif action_id == "apply-targeted-terraform":
            resource = params.get("resource")
            if resource and resource in self.desired_state:
                self.actual_state[resource] = dict(self.desired_state[resource])
            record["result"] = "terraform_correction_applied"
        else:
            raise AdapterError(f"action {action_id!r} is not executable in the sandbox")
        self.actions_run.append(record)
        return record

    def verify(self, resource_id: str) -> dict[str, Any]:
        healthy = self.healthy.get(resource_id, True)
        load = self.cpu_load.get(resource_id, 0.0)
        # A resource counts as recovered when healthy and below the sustained threshold.
        return {"resource": resource_id, "healthy": healthy,
                "cpu": load, "recovered": healthy and load < 85.0}

    # -- experiment hooks ----------------------------------------------------
    def inject_fault(self, scenario: str, resource_id: str) -> ChangeEvent:
        """Scripted faults for the six experiment scenarios (proposal Table 3).

        E1 CPU overload, E2 service failure, E3 Terraform drift, E4 insecure
        configuration, E5 failed deployment, E6 automated remediation.
        """
        allowed_targets = {
            "E1": {"web-01", "web-02"},
            "E2": {"api-01"},
            "E3": {"web-asg"},
            "E4": {"sg-web-public"},
            "E5": {"web-01", "web-02"},
            "E6": {"api-01"},
        }
        if resource_id not in allowed_targets.get(scenario, set()):
            raise ValueError(f"resource '{resource_id}' is not an allowed target for scenario {scenario}")

        ts = _now()
        if scenario in {"E1", "E5"}:
            self.cpu_load[resource_id] = 94.0
        elif scenario in {"E2", "E6"}:
            self.healthy[resource_id] = False
            self.cpu_load[resource_id] = 88.0
        elif scenario == "E3":
            self.actual_state["web-asg"] = {"desired_capacity": 1}
        elif scenario == "E4":
            self.actual_state["sg-web-public"] = {
                "ingress": [{"port": 22, "cidr": "0.0.0.0/0"}, {"port": 443, "cidr": "0.0.0.0/0"}]}
        source = {"E5": "deployment", "E3": "console", "E4": "console"}.get(scenario, "cloudtrail")
        event = ChangeEvent(source=source, resource_id=resource_id, actor="fault-injector", timestamp=ts,
                            summary=f"Fault injection {scenario} on {resource_id}")
        self.change_events.append(event)
        return event

    def reset(self) -> None:
        """Environment reset to a clean state between experiment runs (section 5.10)."""
        self.__init__()  # type: ignore[misc]

    def restore(self, state: dict[str, Any]) -> None:
        """Restore persisted sandbox state after validating event records."""
        self.cpu_load = {key: float(value) for key, value in state["cpu_load"].items()}
        self.healthy = {key: bool(value) for key, value in state["healthy"].items()}
        self.desired_state = state["desired_state"]
        self.actual_state = state["actual_state"]
        self.change_events = [ChangeEvent.model_validate(event) for event in state["change_events"]]
        self.actions_run = state["actions_run"]
        self.history = state["history"]
