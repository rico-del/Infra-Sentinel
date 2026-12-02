"""Rule-based security analysis: Appendix B candidate checks SEC-01..SEC-10.

Checks run against the resource configuration supplied by an adapter's
desired/actual state. Each check is mapped to its CIS AWS Foundations
Benchmark area, and findings are raised with a severity so the incident
classifier can open security incidents from them.
"""
from __future__ import annotations

from typing import Any, Callable

from app.domain import Finding, Severity


CHECKS: list[dict[str, Any]] = []

RECOMMENDATIONS = {
    "SEC-01": "Restrict SSH and RDP ingress to approved administrative networks.",
    "SEC-02": "Replace unrestricted ingress with the minimum required ports and trusted sources.",
    "SEC-03": "Restrict database ingress to the application tier or approved private networks.",
    "SEC-04": "Enable the cloud provider's public-access block controls.",
    "SEC-05": "Enable default encryption for newly created storage objects.",
    "SEC-06": "Enable volume encryption using an approved encryption key.",
    "SEC-07": "Replace wildcard IAM actions and resources with least-privilege statements.",
    "SEC-08": "Rotate the access key and prefer short-lived workload credentials.",
    "SEC-09": "Require IMDSv2 and reject token-less metadata requests.",
    "SEC-10": "Enable the audit trail and log-file integrity validation.",
}


def check(check_id: str, title: str, benchmark_area: str, severity: Severity):
    """Register a check function taking (resource_id, config) -> str | None."""
    def decorator(fn: Callable[..., str | None]) -> Callable[..., str | None]:
        CHECKS.append({"id": check_id, "title": title, "area": benchmark_area,
                       "severity": severity, "fn": fn})
        return fn
    return decorator


ADMIN_PORTS = {22, 3389}
DB_PORTS = {3306, 5432, 1433, 1521, 27017}


def _ingress_rules(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [r for r in config.get("ingress", []) if r.get("cidr") == "0.0.0.0/0"]


@check("SEC-01", "Administrative port open to the internet", "Networking", Severity.P2)
def sec01(resource_id: str, config: dict[str, Any]) -> str | None:
    open_ports = {r.get("port") for r in _ingress_rules(config)}
    exposed = sorted(open_ports & ADMIN_PORTS)
    if exposed:
        return f"administrative ports {exposed} reachable from 0.0.0.0/0"
    return None


@check("SEC-02", "Security group open on all ports", "Networking", Severity.P1)
def sec02(resource_id: str, config: dict[str, Any]) -> str | None:
    for rule in _ingress_rules(config):
        if rule.get("port") in {"all", 0} or config.get("all_ports_open"):
            return "0.0.0.0/0 permitted on all ports"
    return None


@check("SEC-03", "Database port open to the internet", "Networking", Severity.P2)
def sec03(resource_id: str, config: dict[str, Any]) -> str | None:
    exposed = sorted({r.get("port") for r in _ingress_rules(config)} & DB_PORTS)
    if exposed:
        return f"database ports {exposed} reachable from 0.0.0.0/0"
    return None


@check("SEC-04", "Storage without Block Public Access", "Storage", Severity.P2)
def sec04(resource_id: str, config: dict[str, Any]) -> str | None:
    if config.get("public_access_blocked") is False:
        return "bucket does not block public access"
    return None


@check("SEC-05", "Storage without default encryption", "Storage", Severity.P3)
def sec05(resource_id: str, config: dict[str, Any]) -> str | None:
    if config.get("default_encryption") is False:
        return "no default encryption configured"
    return None


@check("SEC-06", "Block storage volume unencrypted", "Storage", Severity.P3)
def sec06(resource_id: str, config: dict[str, Any]) -> str | None:
    if config.get("encrypted") is False:
        return "volume is unencrypted"
    return None


@check("SEC-07", "IAM policy wildcard action and resource", "Identity and access management", Severity.P2)
def sec07(resource_id: str, config: dict[str, Any]) -> str | None:
    for statement in config.get("iam_statements", []):
        if statement.get("action") == "*" and statement.get("resource") == "*":
            return "IAM statement allows * on *"
    return None


@check("SEC-08", "Access key older than 90 days", "Identity and access management", Severity.P3)
def sec08(resource_id: str, config: dict[str, Any]) -> str | None:
    age = config.get("access_key_age_days", 0)
    if isinstance(age, (int, float)) and age > 90:
        return f"access key is {int(age)} days old"
    return None


@check("SEC-09", "Instance metadata service v2 not enforced", "Compute", Severity.P3)
def sec09(resource_id: str, config: dict[str, Any]) -> str | None:
    if config.get("instance_metadata") == "v2_optional":
        return "IMDSv2 optional; token-less metadata requests allowed"
    return None


@check("SEC-10", "Audit trail disabled or log validation off", "Logging", Severity.P2)
def sec10(resource_id: str, config: dict[str, Any]) -> str | None:
    if config.get("audit_trail_enabled") is False or config.get("log_validation") is False:
        return "audit trail not enabled or log validation disabled"
    return None


class SecurityAnalyzer:
    """Evaluates resources against the registered checks (Appendix B)."""

    def analyze(self, actual_state: dict[str, Any]) -> list[Finding]:
        findings: list[Finding] = []
        for resource_id, config in actual_state.items():
            for check_def in CHECKS:
                detail = check_def["fn"](resource_id, config or {})
                if detail:
                    findings.append(Finding(
                        check_id=check_def["id"], category="security", benchmark_area=check_def["area"],
                        resource_id=resource_id, severity=check_def["severity"],
                        title=check_def["title"], detail=detail,
                        recommendation=RECOMMENDATIONS[check_def["id"]]))
        return findings
