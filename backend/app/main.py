"""InfraSentinel control-plane API (FastAPI, presentation layer).

Endpoints cover the six primary screens of section 5.6: incidents, findings,
approvals, audit log, adapter/experiment configuration and the kill switch.
The experiment harness endpoints inject the Table 3 faults (E1-E6) so the
framework can be exercised end to end.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
import os
import statistics
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError

from app.domain import AuditEvent, ExperimentRun, Finding, Incident
from app.persistence import PersistenceStore
from app.adapters.base import AdapterError
from app.service import ControlPlane

control_plane = ControlPlane()
database_url = os.getenv("DATABASE_URL", "sqlite:///./.data/infrasentinel.db")
store = PersistenceStore(database_url)


@asynccontextmanager
async def lifespan(_: FastAPI):
    store.initialize()
    store.restore(control_plane)
    store.persist(control_plane)
    yield

app = FastAPI(title="InfraSentinel API", version="0.2.0",
              description="Policy-controlled observability, security analysis and automated incident response.",
              lifespan=lifespan)
cors_origins = [origin.strip() for origin in os.getenv(
    "INFRA_SENTINEL_CORS_ORIGINS",
    "http://localhost:5173,http://localhost:4173",
).split(",") if origin.strip()]
app.add_middleware(CORSMiddleware, allow_origins=cors_origins,
                   allow_methods=["*"], allow_headers=["*"])


class DecisionRequest(BaseModel):
    actor: str = Field(min_length=2, max_length=80)
    comment: str = Field(min_length=3, max_length=500)


class KillSwitchUpdate(BaseModel):
    engaged: bool
    actor: str = Field(min_length=2, max_length=80)


class FaultInjectionRequest(BaseModel):
    scenario: str = Field(pattern="^(E1|E2|E3|E4|E5|E6)$")
    resource_id: str = Field(default="web-01", min_length=1, max_length=80,
                             pattern="^[a-zA-Z0-9][a-zA-Z0-9._-]*$")


class ExperimentRequest(FaultInjectionRequest):
    evaluation_cycles: int = Field(default=1, ge=1, le=10)


@app.get("/health")
def health() -> dict[str, Any]:
    try:
        database_ready = store.health()
    except SQLAlchemyError as error:
        raise HTTPException(503, f"Database health check failed: {error}") from error
    return {
        "status": "healthy",
        "database": "connected" if database_ready else "unavailable",
        "environment": "sandbox",
        "execution_enabled": not control_plane.kill_switch.engaged,
        "policy_engine": control_plane.policy.engine_name,
        "prometheus": control_plane.prometheus_status,
    }


@app.get("/api/overview")
def overview() -> dict[str, Any]:
    return control_plane.overview()


# -- incidents (Incident View, section 5.6) -----------------------------------
@app.get("/api/incidents", response_model=list[Incident])
def list_incidents(kind: str | None = None) -> list[Incident]:
    items = list(control_plane.incidents.values())
    if kind:
        items = [i for i in items if i.kind.value == kind]
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    return sorted(items, key=lambda i: (order.get(i.severity.value, 9), i.detected_at))


@app.get("/api/incidents/{incident_id}", response_model=Incident)
def get_incident(incident_id: str) -> Incident:
    try:
        return control_plane._require(incident_id)
    except KeyError:
        raise HTTPException(404, "Incident not found")


# -- findings (Findings View) ---------------------------------------------------
@app.get("/api/findings", response_model=list[Finding])
def list_findings(category: str | None = None) -> list[Finding]:
    items = control_plane.findings
    if category:
        items = [f for f in items if f.category == category]
    return items


# -- remediation decision (Approval Decision Screen) ----------------------------
@app.post("/api/incidents/{incident_id}/approve", response_model=Incident)
def approve(incident_id: str, decision: DecisionRequest) -> Incident:
    try:
        return control_plane.approve(incident_id, decision.actor, decision.comment)
    except (ValueError, KeyError) as error:
        raise HTTPException(409, str(error))
    finally:
        store.persist(control_plane)


@app.post("/api/incidents/{incident_id}/reject", response_model=Incident)
def reject(incident_id: str, decision: DecisionRequest) -> Incident:
    try:
        return control_plane.reject(incident_id, decision.actor, decision.comment)
    except (ValueError, KeyError) as error:
        raise HTTPException(409, str(error))
    finally:
        store.persist(control_plane)


@app.post("/api/incidents/{incident_id}/execute", response_model=Incident)
def execute(incident_id: str, decision: DecisionRequest) -> Incident:
    try:
        control_plane.execute(incident_id, decision.actor, decision.comment)
        return control_plane._require(incident_id)
    except PermissionError as error:
        raise HTTPException(403, str(error))
    except KeyError as error:
        raise HTTPException(404, "Incident not found") from error
    except ValueError as error:
        raise HTTPException(409, str(error))
    finally:
        store.persist(control_plane)


# -- governance ------------------------------------------------------------------
@app.get("/api/audit", response_model=list[AuditEvent])
def audit_log() -> list[AuditEvent]:
    return list(reversed(control_plane.audit.records))


@app.get("/api/audit/verify")
def verify_audit() -> dict[str, Any]:
    return {"chain_valid": control_plane.audit.verify_chain()}


@app.post("/api/kill-switch")
def kill_switch(payload: KillSwitchUpdate) -> dict[str, Any]:
    try:
        control_plane.set_kill_switch(payload.engaged, payload.actor)
        return {"kill_switch": control_plane.kill_switch.engaged}
    finally:
        store.persist(control_plane)


@app.get("/api/policy")
def policy_state() -> dict[str, Any]:
    s = control_plane.policy.settings
    return {"engine": control_plane.policy.engine_name,
            "risk_autonomy": {"R0": "auto_approve", "R1": "auto_approve",
                              "R2": "require_approval", "R3": "block"},
            "allowlist": sorted(s.allowlist),
            "min_confidence_auto": s.min_confidence_auto,
            "cooldown_minutes": s.cooldown.total_seconds() / 60,
            "rate_limit": s.rate_limit,
            "environments_permit": sorted(s.environments_permit)}


# -- remediation catalogue (list_actions across adapters) --------------------------
@app.get("/api/actions")
def actions() -> list[dict[str, Any]]:
    return control_plane.orchestrator.action_catalogue()


# -- experiment harness (Table 3 scenarios) -----------------------------------------
@app.post("/api/experiments/fault")
def inject_fault(payload: FaultInjectionRequest) -> dict[str, Any]:
    try:
        event = control_plane.sandbox.inject_fault(payload.scenario, payload.resource_id)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    control_plane.audit.append("experimenter", "fault_injected", payload.resource_id,
                               detail=f"{payload.scenario}: {event.summary}")
    store.persist(control_plane)
    return {"change_event": event.summary, "scenario": payload.scenario}


@app.post("/api/experiments/cycle")
def run_cycle() -> dict[str, Any]:
    try:
        return control_plane.evaluate_cycle()
    except AdapterError as error:
        raise HTTPException(503, str(error)) from error
    finally:
        store.persist(control_plane)


@app.get("/api/experiments/runs", response_model=list[ExperimentRun])
def experiment_runs() -> list[ExperimentRun]:
    return sorted(control_plane.experiment_runs.values(), key=lambda run: run.started_at, reverse=True)


@app.get("/api/experiments/summary")
def experiment_summary() -> dict[str, Any]:
    runs = list(control_plane.experiment_runs.values())
    groups: dict[tuple[str, str], list[ExperimentRun]] = {}
    for run in runs:
        groups.setdefault((run.scenario, run.arm), []).append(run)

    summaries = []
    for (scenario, arm), group in sorted(groups.items()):
        minimum = 10 if arm == "A" else 20
        metric_summaries: dict[str, Any] = {}
        for field in ("detection_latency_seconds", "recovery_latency_seconds"):
            values = [getattr(run, field) for run in group if getattr(run, field) is not None]
            eligible = len(values) >= minimum
            summary: dict[str, Any] = {
                "sample_size": len(values),
                "required_sample_size": minimum,
                "eligible_for_reporting": eligible,
            }
            if eligible:
                quartiles = statistics.quantiles(values, n=4, method="inclusive")
                summary.update({
                    "median_seconds": statistics.median(values),
                    "q1_seconds": quartiles[0],
                    "q3_seconds": quartiles[2],
                    "iqr_seconds": quartiles[2] - quartiles[0],
                })
            else:
                summary.update({
                    "median_seconds": None, "q1_seconds": None,
                    "q3_seconds": None, "iqr_seconds": None,
                })
            metric_summaries[field] = summary
        summaries.append({
            "scenario": scenario,
            "arm": arm,
            "runs": len(group),
            "minimum_repetitions": minimum,
            "metrics": metric_summaries,
        })
    return {
        "runs_recorded": len(runs),
        "comparative_analysis_available": False,
        "groups": summaries,
    }


@app.post("/api/experiments/run", response_model=ExperimentRun)
def run_experiment(payload: ExperimentRequest) -> ExperimentRun:
    try:
        return control_plane.run_experiment(payload.scenario, payload.resource_id, payload.evaluation_cycles)
    except AdapterError as error:
        raise HTTPException(503, str(error)) from error
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    finally:
        store.persist(control_plane)


@app.post("/api/experiments/reset")
def reset_environment() -> dict[str, Any]:
    try:
        control_plane.reset_sandbox()
        return {"reset": True}
    finally:
        store.persist(control_plane)
