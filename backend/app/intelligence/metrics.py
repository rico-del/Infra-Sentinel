"""Metric anomaly detection (section 5.4).

A sustained-threshold rule is combined with an exponentially weighted moving
average and z-score check to catch deviations from the learned baseline.
Evaluation windows and thresholds live in DetectionConfig and are tuned on the
calibration set only.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from app.domain import IncidentKind, Severity, Signal


@dataclass
class DetectionConfig:
    sustained_threshold: float = 85.0      # percent CPU
    sustained_windows: int = 3             # consecutive evaluation windows
    ewma_alpha: float = 0.3
    z_score_limit: float = 3.0
    min_baseline_points: int = 5


@dataclass
class MetricEvaluation:
    resource_id: str
    metric: str
    latest_value: float
    sustained_breach: bool
    ewma_value: float
    z_score: float
    baseline_mean: float


def _baseline(history: list[float]) -> tuple[float, float]:
    """EWMA baseline mean and residual standard deviation."""
    if not history:
        return 0.0, 0.0
    alpha = 0.3
    mean = history[0]
    residuals: list[float] = []
    for point in history[1:]:
        residuals.append(point - mean)
        mean = alpha * point + (1 - alpha) * mean
    if len(residuals) < 2:
        return mean, 0.0
    variance = sum(r * r for r in residuals) / (len(residuals) - 1)
    return mean, math.sqrt(variance)


class MetricDetector:
    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()
        self.breach_streaks: dict[str, int] = {}

    def evaluate(self, signals: list[Signal]) -> list[MetricEvaluation]:
        """Evaluate the latest metric signal per (resource, metric)."""
        by_series: dict[tuple[str, str], list[Signal]] = {}
        for signal in signals:
            if signal.kind == "metric":
                by_series.setdefault((signal.resource_id, signal.name), []).append(signal)
        evaluations: list[MetricEvaluation] = []
        for (resource_id, metric), series in by_series.items():
            series.sort(key=lambda s: s.timestamp)
            history = [s.value for s in series]
            latest = history[-1]
            mean, deviation = _baseline(history[:-1])
            ewma_value = mean
            alpha = self.config.ewma_alpha
            for point in history:
                ewma_value = alpha * point + (1 - alpha) * ewma_value
            z = (latest - mean) / deviation if deviation > 0 else 0.0
            key = f"{resource_id}:{metric}"
            if latest >= self.config.sustained_threshold:
                self.breach_streaks[key] = self.breach_streaks.get(key, 0) + 1
            else:
                self.breach_streaks[key] = 0
            evaluations.append(MetricEvaluation(
                resource_id=resource_id, metric=metric, latest_value=latest,
                sustained_breach=self.breach_streaks[key] >= self.config.sustained_windows,
                ewma_value=round(ewma_value, 2), z_score=round(z, 2), baseline_mean=round(mean, 2)))
        return evaluations


def severity_from_impact(criticality: int, breached_slo: bool) -> Severity:
    """Severity derives from resource criticality and SLO impact (section 5.4)."""
    if criticality <= 1 and breached_slo:
        return Severity.P1
    if criticality <= 1:
        return Severity.P2
    if criticality <= 2:
        return Severity.P3
    return Severity.P4


def classify(kind: IncidentKind, criticality: int, breached_slo: bool = False) -> tuple[IncidentKind, Severity]:
    return kind, severity_from_impact(criticality, breached_slo)
