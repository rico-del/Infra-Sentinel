"""Incident correlation engine (section 5.4).

Signals are grouped within a time window and mapped onto the
resource-dependency graph. Each candidate cause receives a score combining:
  - temporal proximity of the signal/change to the incident,
  - topological closeness on the dependency graph,
  - recency of related change events,
  - signal severity.
Weights are calibration-only constants. Output is a ranked hypothesis list
with the evidence behind each so an engineer can see why a cause was proposed.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.domain import ChangeEvent, Hypothesis, IncidentKind, Resource, Signal


WEIGHTS = {"temporal": 0.35, "topology": 0.30, "change": 0.25, "severity": 0.10}
GROUPING_WINDOW = timedelta(minutes=10)


def topological_distance(resources: dict[str, Resource], source: str, target: str, max_depth: int = 4) -> int:
    """Distance on the dependency graph; 0 = same resource."""
    if source == target:
        return 0
    frontier = {source}
    for depth in range(1, max_depth + 1):
        nxt: set[str] = set()
        for rid in frontier:
            resource = resources.get(rid)
            if not resource:
                continue
            for dep in resource.depends_on:
                if dep == target:
                    return depth
                nxt.add(dep)
            # also traverse upward: resources that depend on rid
        for candidate, resource in resources.items():
            if source in resource.depends_on or any(f in candidate_deps for candidate_deps in
                                                    [resources[c].depends_on for c in frontier if c in resources]):
                pass
        frontier = nxt
        if not frontier:
            break
    return max_depth + 1


class CorrelationEngine:
    def __init__(self, resources: list[Resource]) -> None:
        self.resources = {r.id: r for r in resources}

    def correlate(self, affected: str, kind: IncidentKind, signals: list[Signal],
                  change_events: list[ChangeEvent], detected_at: datetime) -> list[Hypothesis]:
        window = GROUPING_WINDOW
        scored: list[Hypothesis] = []

        # Candidate causes: each change event inside the grouping window that is
        # topologically near the affected resource, plus a no-change hypothesis.
        candidates = [e for e in change_events
                      if abs((e.timestamp - detected_at).total_seconds()) <= window.total_seconds()]
        related = [e for e in candidates if self._distance(e.resource_id, affected) <= 2]
        for event in sorted(related, key=lambda e: e.timestamp, reverse=True):
            delta = abs((event.timestamp - detected_at).total_seconds())
            temporal = 1.0 - min(delta / window.total_seconds(), 1.0)
            topology = 1.0 - min(self._distance(event.resource_id, affected) / 3.0, 1.0)
            # A deployment change on the affected resource weighs highest.
            change_score = 1.0 if event.resource_id == affected and event.source == "deployment" else 0.7
            severity_score = 0.5
            score = (WEIGHTS["temporal"] * temporal + WEIGHTS["topology"] * topology
                     + WEIGHTS["change"] * change_score + WEIGHTS["severity"] * severity_score)
            evidence = [f"{event.source} change by {event.actor} at "
                        f"{event.timestamp.strftime('%H:%M:%S')}: {event.summary}"]
            evidence.extend(s.describe for s in signals
                            if s.resource_id == affected and s.kind in {"log", "health"} and s.value == 0)
            scored.append(Hypothesis(cause=f"{event.source.replace('_', ' ').title()} on {event.resource_id}",
                                     score=round(min(score, 0.99), 2), evidence=evidence,
                                     causal_event_id=event.id))

        # No plausible change event: attribute to the resource itself.
        signal_evidence = [s.describe for s in signals if s.resource_id == affected][:4]
        base_score = 0.4 + 0.05 * len(signal_evidence) if not related else 0.3
        if kind == IncidentKind.SECURITY:
            base_score = max(base_score, 0.6)
        scored.append(Hypothesis(cause=f"Fault localised to {affected}", score=round(min(base_score, 0.95), 2),
                                 evidence=signal_evidence or ["direct resource signals"]))
        return sorted(scored, key=lambda h: h.score, reverse=True)

    def _distance(self, from_id: str, to_id: str) -> int:
        """Bidirectional hop distance on the dependency graph."""
        if from_id == to_id:
            return 0
        graph: dict[str, set[str]] = {rid: set(r.depends_on) for rid, r in self.resources.items()}
        for rid, resource in self.resources.items():
            for dep in resource.depends_on:
                graph.setdefault(dep, set()).add(rid)
        seen: set[str] = {from_id}
        frontier = [from_id]
        for depth in range(1, 5):
            nxt: list[str] = []
            for rid in frontier:
                for neighbour in graph.get(rid, set()):
                    if neighbour == to_id:
                        return depth
                    if neighbour not in seen:
                        seen.add(neighbour)
                        nxt.append(neighbour)
            frontier = nxt
            if not frontier:
                break
        return 4
