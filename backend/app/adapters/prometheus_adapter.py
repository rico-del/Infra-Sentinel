"""Prometheus adapter: HTTP API queries and Alertmanager webhook ingestion.

Metrics come in over the query API (section 5.11); alerts received through the
webhook receiver are converted to normalised signals so Alertmanager joins the
same pipeline as adapter-collected metrics.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.adapters.base import AdapterError, ProviderAdapter
from app.domain import ChangeEvent, Resource, Signal


class PrometheusAdapter(ProviderAdapter):
    name = "prometheus"
    CPU_QUERY = '100 * (1 - avg by(instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))'

    def __init__(self, base_url: str = "http://localhost:9090") -> None:
        self.base_url = base_url.rstrip("/")

    # -- queries --------------------------------------------------------------
    def query_range(self, query: str, minutes: int = 15, step: str = "60s",
                    signal_name: str | None = None) -> list[Signal]:
        end = datetime.now(timezone.utc)
        params = {"query": query, "start": (end - timedelta(minutes=minutes)).timestamp(),
                  "end": end.timestamp(), "step": step}
        data = self._get("/api/v1/query_range", params)
        signals: list[Signal] = []
        for result in data["result"]:
            resource_id = result["metric"].get("instance", result["metric"].get("job", "unknown"))
            for ts, value in result["values"]:
                signals.append(Signal(
                    kind="metric", resource_id=resource_id, provider=self.name,
                    name=result["metric"].get("__name__", signal_name or "prometheus_query"),
                    value=float(value), unit="", timestamp=datetime.fromtimestamp(float(ts), tz=timezone.utc)))
        return signals

    def alert_webhook(self, payload: dict[str, Any]) -> list[Signal]:
        """Convert an Alertmanager webhook body into normalised signals."""
        signals: list[Signal] = []
        for alert in payload.get("alerts", []):
            labels = alert.get("labels", {})
            annotations = alert.get("annotations", {})
            signals.append(Signal(
                kind="metric", resource_id=labels.get("instance", "unknown"), provider=self.name,
                name=labels.get("alertname", "alert"),
                value=1.0 if labels.get("status", alert.get("status", "firing")) == "firing" else 0.0,
                attributes={"severity": labels.get("severity", "warning"),
                            "description": annotations.get("description", ""),
                            "runbook_url": annotations.get("runbook_url", "")}))
        return signals

    # -- interface plumbing ---------------------------------------------------
    def discover_resources(self) -> list[Resource]:
        return []

    def collect_signals(self, window_minutes: int = 15) -> list[Signal]:
        return [
            *self.query_range("up", minutes=window_minutes, signal_name="service_availability"),
            *self.query_range(self.CPU_QUERY, minutes=window_minutes, signal_name="cpu_utilization"),
        ]

    def check_health(self) -> bool:
        try:
            response = httpx.get(f"{self.base_url}/-/healthy", timeout=3.0)
            response.raise_for_status()
            return True
        except httpx.HTTPError as error:
            raise AdapterError(f"Prometheus health check failed: {error}") from error

    def get_change_events(self, since: datetime) -> list[ChangeEvent]:
        return []

    def get_desired_state(self) -> dict[str, Any]:
        return {}

    def get_actual_state(self) -> dict[str, Any]:
        return {}

    def list_actions(self) -> list[dict[str, Any]]:
        return []

    def execute(self, action_id: str, params: dict[str, str], dry_run: bool) -> dict[str, Any]:
        raise AdapterError("Prometheus observes; it does not execute remediation")

    def verify(self, resource_id: str) -> dict[str, Any]:
        data = self._get("/api/v1/query", {"query": f"up{{instance=\"{resource_id}\"}}"})
        results = data.get("result", [])
        up = float(results[0]["value"][1]) if results else 0.0
        return {"resource": resource_id, "up": up, "recovered": up == 1.0}

    def _get(self, path: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            response = httpx.get(f"{self.base_url}{path}", params=params, timeout=5.0)
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, ValueError) as error:
            raise AdapterError(f"Prometheus query failed: {error}") from error
        if body.get("status") != "success":
            raise AdapterError(f"Prometheus query error: {body.get('error')}")
        return body.get("data", {})
