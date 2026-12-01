"""Terraform adapter: declared state, refresh-only plan drift, targeted applies.

Drift analysis design (section 5.4): the adapter runs `terraform plan
-refresh-only -detailed-exitcode` to find differences between declared and
actual state. In sandbox/test mode the same diffing logic runs against state
dictionaries supplied by another adapter, which keeps the drift module
unit-testable without the Terraform CLI.
"""
from __future__ import annotations

import json
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from app.adapters.base import AdapterError, ProviderAdapter
from app.domain import ChangeEvent, Resource, Signal


class TerraformAdapter(ProviderAdapter):
    name = "terraform"

    def __init__(self, working_dir: str | None = None) -> None:
        self.working_dir = Path(working_dir) if working_dir else None
        # A peer adapter supplies actual state when Terraform itself is absent.
        self.actual_state_supplier: Any = None

    # -- declared state -------------------------------------------------------
    def get_desired_state(self) -> dict[str, Any]:
        if self.working_dir and (self.working_dir / "terraform.tfstate").exists():
            state = json.loads((self.working_dir / "terraform.tfstate").read_text())
            return state.get("outputs", state)
        raise AdapterError("no Terraform state available")

    def get_actual_state(self) -> dict[str, Any]:
        if self.actual_state_supplier is not None:
            return self.actual_state_supplier.get_actual_state()
        return self._plan_diff() or {}

    # -- refresh-only plan ----------------------------------------------------
    def plan_diff(self) -> list[dict[str, str]]:
        """Run a refresh-only plan and return the resource-level differences."""
        if not self.working_dir:
            supplier = self.actual_state_supplier
            if supplier is None:
                raise AdapterError("no Terraform working directory or actual-state supplier")
            return _diff_states(supplier.get_desired_state(), supplier.get_actual_state())
        result = subprocess.run(
            ["terraform", "plan", "-refresh-only", "-detailed-exitcode", "-json"],
            cwd=self.working_dir, capture_output=True, text=True, check=False)
        # Exit codes: 0 = no changes, 1 = error, 2 = changes present
        if result.returncode == 1:
            raise AdapterError(f"terraform plan failed: {result.stderr[:400]}")
        if result.returncode == 0:
            return []
        diffs: list[dict[str, str]] = []
        for line in result.stdout.splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("type") == "change_summary" or entry.get("@level") == "error":
                continue
            change = entry.get("change")
            if change:
                diffs.append({"address": entry.get("address", "?"), "action": change.get("action", "?")})
        return diffs

    # -- interface plumbing ---------------------------------------------------
    def discover_resources(self) -> list[Resource]:
        return []

    def collect_signals(self, window_minutes: int = 15) -> list[Signal]:
        return []

    def get_change_events(self, since: datetime) -> list[ChangeEvent]:
        return []

    def list_actions(self) -> list[dict[str, Any]]:
        return [{"id": "apply-targeted-terraform", "title": "Apply targeted Terraform correction",
                 "risk": "R2", "reversible": True, "targets": ["*"]}]

    def execute(self, action_id: str, params: dict[str, str], dry_run: bool) -> dict[str, Any]:
        if self.working_dir is None:
            return {"action": action_id, "dry_run": dry_run, "result": "delegated_to_peer"}
        cmd = ["terraform", "apply", "-auto-approve", f"-target={params['resource']}"]
        if dry_run:
            cmd = ["terraform", "plan", f"-target={params['resource']}"]
        result = subprocess.run(cmd, cwd=self.working_dir, capture_output=True, text=True, check=False)
        return {"action": action_id, "dry_run": dry_run, "exit_code": result.returncode,
                "output": result.stdout[-2000:]}

    def verify(self, resource_id: str) -> dict[str, Any]:
        diffs = self.plan_diff()
        return {"resource": resource_id, "recovered": not any(d["address"].startswith(resource_id)
                                                              for d in diffs)}


def _diff_states(desired: dict[str, Any], actual: dict[str, Any]) -> list[dict[str, str]]:
    """Resource-level diff between declared and observed configuration."""
    diffs: list[dict[str, str]] = []
    for resource, want in desired.items():
        have = actual.get(resource)
        if have != want:
            diffs.append({"address": resource, "action": "update"})
    for resource in set(actual) - set(desired):
        diffs.append({"address": resource, "action": "orphaned"})
    return diffs
