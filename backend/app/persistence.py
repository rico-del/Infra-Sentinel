"""Durable repositories for control-plane records and sandbox state."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import (
    JSON, Column, DateTime, Integer, MetaData, String, Table, create_engine,
    delete, insert, select, text,
)
from sqlalchemy.engine import Engine

from app.domain import AuditEvent, ExperimentRun, Finding, Incident

metadata = MetaData()

incidents_table = Table(
    "incidents", metadata,
    Column("id", String(80), primary_key=True),
    Column("resource_id", String(200), nullable=False, index=True),
    Column("severity", String(8), nullable=False, index=True),
    Column("status", String(32), nullable=False, index=True),
    Column("detected_at", DateTime(timezone=True), nullable=False, index=True),
    Column("payload", JSON, nullable=False),
)
findings_table = Table(
    "findings", metadata,
    Column("id", String(80), primary_key=True),
    Column("resource_id", String(200), nullable=False, index=True),
    Column("category", String(32), nullable=False, index=True),
    Column("severity", String(8), nullable=False, index=True),
    Column("detected_at", DateTime(timezone=True), nullable=False, index=True),
    Column("payload", JSON, nullable=False),
)
audit_table = Table(
    "audit_events", metadata,
    Column("sequence", Integer, primary_key=True, autoincrement=True),
    Column("id", String(80), nullable=False, unique=True),
    Column("timestamp", DateTime(timezone=True), nullable=False, index=True),
    Column("actor", String(80), nullable=False),
    Column("event", String(120), nullable=False, index=True),
    Column("target", String(200), nullable=False),
    Column("hash", String(64), nullable=False, unique=True),
    Column("payload", JSON, nullable=False),
)
experiments_table = Table(
    "experiment_runs", metadata,
    Column("id", String(80), primary_key=True),
    Column("scenario", String(8), nullable=False, index=True),
    Column("arm", String(32), nullable=False, index=True),
    Column("target", String(200), nullable=False),
    Column("status", String(32), nullable=False, index=True),
    Column("started_at", DateTime(timezone=True), nullable=False, index=True),
    Column("completed_at", DateTime(timezone=True), nullable=False),
    Column("payload", JSON, nullable=False),
)
state_table = Table(
    "control_state", metadata,
    Column("key", String(80), primary_key=True),
    Column("payload", JSON, nullable=False),
)


class PersistenceStore:
    """SQLAlchemy-backed persistence; DATABASE_URL may target PostgreSQL or SQLite."""

    def __init__(self, database_url: str, engine: Engine | None = None) -> None:
        if database_url.startswith("sqlite:///") and database_url != "sqlite:///:memory:":
            db_path = database_url.removeprefix("sqlite:///")
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite:") else {}
        self.engine = engine or create_engine(
            database_url, pool_pre_ping=True, connect_args=connect_args,
        )

    def initialize(self) -> None:
        metadata.create_all(self.engine)

    def health(self) -> bool:
        with self.engine.connect() as connection:
            return connection.execute(text("SELECT 1")).scalar_one() == 1

    def persist(self, control_plane: Any) -> None:
        incident_rows = [
            {
                "id": item.id, "resource_id": item.resource_id, "severity": item.severity.value,
                "status": item.status.value, "detected_at": item.detected_at,
                "payload": item.model_dump(mode="json"),
            }
            for item in control_plane.incidents.values()
        ]
        finding_rows = [
            {
                "id": item.id, "resource_id": item.resource_id, "category": item.category,
                "severity": item.severity.value, "detected_at": item.detected_at,
                "payload": item.model_dump(mode="json"),
            }
            for item in control_plane.findings
        ]
        experiment_rows = [
            {
                "id": item.id, "scenario": item.scenario, "arm": item.arm, "target": item.target,
                "status": item.status, "started_at": item.started_at, "completed_at": item.completed_at,
                "payload": item.model_dump(mode="json"),
            }
            for item in control_plane.experiment_runs.values()
        ]
        sandbox = control_plane.sandbox
        state: dict[str, Any] = {
            "sandbox": {
                "cpu_load": sandbox.cpu_load,
                "healthy": sandbox.healthy,
                "desired_state": sandbox.desired_state,
                "actual_state": sandbox.actual_state,
                "change_events": [event.model_dump(mode="json") for event in sandbox.change_events],
                "actions_run": sandbox.actions_run,
                "history": sandbox.history,
            },
            "kill_switch": control_plane.kill_switch.engaged,
            "action_log": [
                {"resource": resource, "timestamp": timestamp.isoformat()}
                for resource, timestamp in control_plane.policy.action_log
            ],
            "detector_streaks": control_plane.detector.breach_streaks,
            "executed_keys": sorted(control_plane.orchestrator.executed_keys),
            "since": control_plane.since.isoformat(),
        }

        with self.engine.begin() as connection:
            for table, rows in (
                (incidents_table, incident_rows),
                (findings_table, finding_rows),
                (experiments_table, experiment_rows),
            ):
                connection.execute(delete(table))
                if rows:
                    connection.execute(insert(table), rows)

            existing_audit_ids = set(connection.scalars(select(audit_table.c.id)))
            audit_rows = [
                {
                    "id": event.id, "timestamp": event.timestamp, "actor": event.actor,
                    "event": event.event, "target": event.target, "hash": event.hash,
                    "payload": event.model_dump(mode="json"),
                }
                for event in control_plane.audit.records if event.id not in existing_audit_ids
            ]
            if audit_rows:
                connection.execute(insert(audit_table), audit_rows)

            connection.execute(delete(state_table))
            connection.execute(insert(state_table), [
                {"key": key, "payload": payload} for key, payload in state.items()
            ])

    def restore(self, control_plane: Any) -> None:
        with self.engine.connect() as connection:
            incident_payloads = connection.scalars(select(incidents_table.c.payload)).all()
            finding_payloads = connection.scalars(select(findings_table.c.payload)).all()
            audit_payloads = connection.scalars(
                select(audit_table.c.payload).order_by(audit_table.c.sequence)
            ).all()
            experiment_payloads = connection.scalars(
                select(experiments_table.c.payload).order_by(experiments_table.c.started_at)
            ).all()
            state = {
                key: payload
                for key, payload in connection.execute(
                    select(state_table.c.key, state_table.c.payload)
                ).all()
            }

        control_plane.incidents = {
            item.id: item for item in (Incident.model_validate(data) for data in incident_payloads)
        }
        control_plane.findings = [Finding.model_validate(data) for data in finding_payloads]
        if audit_payloads:
            control_plane.audit.records = [AuditEvent.model_validate(data) for data in audit_payloads]
        control_plane.experiment_runs = {
            item.id: item for item in (ExperimentRun.model_validate(data) for data in experiment_payloads)
        }
        if "sandbox" in state:
            control_plane.sandbox.restore(state["sandbox"])
        control_plane.kill_switch.engaged = bool(state.get("kill_switch", False))
        control_plane.policy.action_log = [
            (item["resource"], datetime.fromisoformat(item["timestamp"]))
            for item in state.get("action_log", [])
        ]
        control_plane.detector.breach_streaks = state.get("detector_streaks", {})
        control_plane.orchestrator.executed_keys = set(state.get("executed_keys", []))
        if "since" in state:
            control_plane.since = datetime.fromisoformat(state["since"])
