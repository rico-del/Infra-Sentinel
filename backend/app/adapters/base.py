"""Provider adapter interface (proposal Table 5).

Every provider is integrated through this interface; the layers above the
adapter are provider-agnostic. Connecting a new environment (Kubernetes is
specified but deferred, Table 6) means implementing these operations without
modifying the core engines.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from app.domain import ChangeEvent, Finding, Resource, Signal


class AdapterError(RuntimeError):
    """Raised on provider failures; the orchestrator treats this as fail-safe."""


class ProviderAdapter(ABC):
    name: str = "abstract"

    @abstractmethod
    def discover_resources(self) -> list[Resource]:
        """Enumerate resources and dependencies to build inventory and topology."""

    @abstractmethod
    def collect_signals(self, window_minutes: int = 15) -> list[Signal]:
        """Return normalised metrics, logs and health checks for a time window."""

    @abstractmethod
    def get_change_events(self, since: datetime) -> list[ChangeEvent]:
        """Return deployments, applies and console changes since a time."""

    @abstractmethod
    def get_desired_state(self) -> dict[str, Any]:
        """Declared configuration for drift / security analysis."""

    @abstractmethod
    def get_actual_state(self) -> dict[str, Any]:
        """Observed configuration for drift / security analysis."""

    @abstractmethod
    def list_actions(self) -> list[dict[str, Any]]:
        """Advertise supported remediation actions with risk class and parameters."""

    @abstractmethod
    def execute(self, action_id: str, params: dict[str, str], dry_run: bool) -> dict[str, Any]:
        """Perform or simulate a remediation action. Returns an execution record."""

    @abstractmethod
    def verify(self, resource_id: str) -> dict[str, Any]:
        """Run post-action health checks and report the outcome."""
