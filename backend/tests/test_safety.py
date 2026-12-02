import httpx
import pytest
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from app.adapters.prometheus_adapter import PrometheusAdapter
from app.domain import (
    Incident, IncidentKind, IncidentStatus, PolicyDecision, PolicyOutcome,
    ProposedRemediation, RemediationAction, RiskClass, Severity,
)
from app.governance.policy_engine import PolicyEngine, PolicySettings
from app.persistence import PersistenceStore
from app.service import ControlPlane

import app.main as main


main.store = PersistenceStore("sqlite://", engine=create_engine(
    "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
))
app = main.app
control_plane = main.control_plane


def setup_function() -> None:
    control_plane.reset_sandbox()


def test_health_and_overview_report_sandbox_state(client: TestClient) -> None:
    health = client.get("/health")
    overview = client.get("/api/overview")

    assert health.status_code == 200
    assert health.json()["environment"] == "sandbox"
    assert overview.status_code == 200
    assert overview.json()["monitored_resources"] == 7
    assert overview.json()["healthy_resources"] == 7
    assert overview.json()["infrastructure_health"] == "healthy"
    cpu = {item["resource_id"]: item["cpu_percent"] for item in overview.json()["cpu_observations"]}
    assert cpu["web-01"] == 34.0


def test_fault_injection_rejects_resources_outside_scenario_allowlist(client: TestClient) -> None:
    response = client.post("/api/experiments/fault", json={
        "scenario": "E4",
        "resource_id": "db-01",
    })

    assert response.status_code == 422
    assert control_plane.sandbox.actual_state["sg-web-public"]["ingress"][0]["cidr"] == "10.0.0.0/8"


def test_fault_injection_accepts_only_the_scenario_target(client: TestClient) -> None:
    response = client.post("/api/experiments/fault", json={
        "scenario": "E4",
        "resource_id": "sg-web-public",
    })

    assert response.status_code == 200
    assert response.json()["scenario"] == "E4"
    assert control_plane.sandbox.actual_state["sg-web-public"]["ingress"][0]["cidr"] == "0.0.0.0/0"


def test_sandbox_reset_clears_detections_but_retains_audit(client: TestClient) -> None:
    control_plane.findings.append(control_plane.security.analyze(
        control_plane.sandbox.get_actual_state()
    )[0])
    control_plane.incidents["test"] = Incident(
        title="test", kind=IncidentKind.RELIABILITY, severity=Severity.P2,
        resource_id="web-01", summary="test",
    )
    event_count = len(control_plane.audit.records)

    response = client.post("/api/experiments/reset")

    assert response.status_code == 200
    assert not control_plane.findings
    assert not control_plane.incidents
    assert len(control_plane.audit.records) == event_count + 1
    assert control_plane.audit.verify_chain()


def test_kill_switch_blocks_live_action_execution() -> None:
    plane = ControlPlane()
    incident = Incident(
        title="sandbox test", kind=IncidentKind.RELIABILITY, severity=Severity.P2,
        status=IncidentStatus.APPROVED, resource_id="api-01", summary="test",
    )
    action = RemediationAction(
        id="restart-api", title="Restart API service", risk=RiskClass.R1,
        adapter="sandbox", parameters={"target": "api-01"}, reversible=True,
    )
    incident.remediation = ProposedRemediation(
        incident_id=incident.id,
        action=action,
        decision=PolicyDecision(outcome=PolicyOutcome.AUTO_APPROVE, risk=RiskClass.R1),
        dry_run_passed=True,
    )
    plane.incidents[incident.id] = incident
    plane.kill_switch.engaged = True
    executions_before = len(plane.sandbox.actions_run)

    try:
        plane.execute(incident.id, "operator", "approved test execution")
    except PermissionError as error:
        assert "kill switch" in str(error)
    else:
        raise AssertionError("an engaged kill switch must block execution")

    assert len(plane.sandbox.actions_run) == executions_before
    assert any(event.event == "execution_blocked_by_kill_switch" for event in plane.audit.records)


def test_experiment_execution_and_history_are_persisted(client: TestClient) -> None:
    response = client.post("/api/experiments/run", json={
        "scenario": "E4",
        "resource_id": "sg-web-public",
        "evaluation_cycles": 1,
    })

    assert response.status_code == 200
    run = response.json()
    assert run["scenario"] == "E4"
    assert run["arm"] == "C"
    assert run["detection_latency_seconds"] is not None
    assert run["recovery_latency_seconds"] is None

    restored = ControlPlane()
    main.store.restore(restored)
    assert run["id"] in restored.experiment_runs
    assert restored.sandbox.actual_state["sg-web-public"]["ingress"][0]["cidr"] == "0.0.0.0/0"
    assert restored.audit.verify_chain()


def test_service_failure_can_be_correlated_and_recovered_in_sandbox(client: TestClient) -> None:
    experiment = client.post("/api/experiments/run", json={
        "scenario": "E2", "resource_id": "api-01", "evaluation_cycles": 1,
    })
    assert experiment.status_code == 200
    run = experiment.json()
    assert run["status"] == "detected"
    assert run["detection_latency_seconds"] is not None
    incident_id = run["opened_incident_ids"][0]
    incident = client.get(f"/api/incidents/{incident_id}").json()
    assert incident["hypotheses"]
    assert incident["remediation"]["action"]["id"] == "restart-api"

    execution = client.post(f"/api/incidents/{incident_id}/execute", json={
        "actor": "sandbox-operator", "comment": "Run the approved sandbox recovery test",
    })
    assert execution.status_code == 200
    assert execution.json()["status"] == "resolved"
    assert execution.json()["verification_result"]
    assert control_plane.sandbox.healthy["api-01"]


def test_sqlite_records_survive_store_recreation(tmp_path: Path) -> None:
    database_url = f"sqlite:///{tmp_path}/restart-check.db"
    first_store = PersistenceStore(database_url)
    first_store.initialize()
    first_plane = ControlPlane()
    run = first_plane.run_experiment("E4", "sg-web-public", 1)
    first_store.persist(first_plane)
    first_store.engine.dispose()

    restarted_store = PersistenceStore(database_url)
    restarted_store.initialize()
    restored_plane = ControlPlane()
    restarted_store.restore(restored_plane)

    assert restored_plane.experiment_runs[run.id].scenario == "E4"
    assert restored_plane.findings
    assert restored_plane.sandbox.actual_state["sg-web-public"]["ingress"][0]["cidr"] == "0.0.0.0/0"
    assert restored_plane.audit.verify_chain()
    restarted_store.engine.dispose()


def test_opa_unavailable_fails_closed() -> None:
    engine = PolicyEngine(PolicySettings(opa_url="http://127.0.0.1:1"))
    action = RemediationAction(
        id="restart-api", title="Restart API service", risk=RiskClass.R1,
        adapter="sandbox", parameters={"target": "api-01"}, reversible=True,
    )

    decision = engine.evaluate("inc-test", action, 0.9, "sandbox")

    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.failed_checks == ["opa_unavailable"]


def test_prometheus_range_metrics_are_normalized(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_get(url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(200, json={
            "status": "success",
            "data": {"result": [{
                "metric": {"instance": "node-01:9100"},
                "values": [[1_780_000_000, "23.5"]],
            }]},
        }, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", fake_get)
    signals = PrometheusAdapter("http://prometheus").collect_signals()

    assert [signal.name for signal in signals] == ["service_availability", "cpu_utilization"]
    assert all(signal.provider == "prometheus" for signal in signals)
    assert signals[1].value == 23.5


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client
