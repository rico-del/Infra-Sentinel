// InfraSentinel API client - typed against the backend domain models.
export type Severity = "P1" | "P2" | "P3" | "P4";
export type Risk = "R0" | "R1" | "R2" | "R3";

export interface Hypothesis { cause: string; score: number; evidence: string[]; causal_event_id?: string }
export interface PolicyDecision { outcome: string; risk: Risk; passed_checks: string[]; failed_checks: string[]; reasons: string[] }
export interface RemediationAction { id: string; title: string; risk: Risk; adapter: string; parameters: Record<string, string>; reversible: boolean }
export interface ProposedRemediation { incident_id: string; action: RemediationAction; decision: PolicyDecision; dry_run_passed: boolean }
export interface TimelineEntry { timestamp: string; event: string }
export interface Incident {
  id: string; title: string; kind: "reliability" | "security" | "drift" | "deployment";
  severity: Severity; status: string; resource_id: string; environment: string;
  detected_at: string; summary: string; hypotheses: Hypothesis[];
  signals: string[]; change_event_ids: string[];
  remediation?: ProposedRemediation; timeline: TimelineEntry[]; verification_result?: string;
}
export interface Finding {
  id: string; check_id: string; category: string; benchmark_area: string;
  resource_id: string; environment: string; severity: Severity; title: string;
  detail: string; recommendation: string; status: string; detected_at: string;
}
export interface AuditEvent { id: string; timestamp: string; actor: string; event: string; target: string; detail: string; previous_hash: string; hash: string }
export interface ExperimentRun {
  id: string; scenario: string; arm: string; target: string;
  started_at: string; completed_at: string; status: string;
  evaluation_cycles: number; signal_count: number; opened_incident_ids: string[];
  detection_latency_seconds: number | null; recovery_latency_seconds: number | null;
  result_summary: string;
}
export interface Overview {
  open_incidents: number; awaiting_approval: number; open_findings: number;
  adapters: { name: string; status: string; detail?: string | null }[]; kill_switch: boolean; audit_chain_valid: boolean;
  environment: string;
  monitored_resources: number;
  infrastructure_health: "healthy" | "degraded" | "unknown";
  healthy_resources: number;
  cpu_observations: { resource_id: string; cpu_percent: number; healthy: boolean }[];
  incident_severity_counts: Record<Severity, number>;
  incident_status_counts: Record<string, number>;
  finding_category_counts: Record<string, number>;
  experiment_runs_recorded: number;
  recent_experiment_runs: ExperimentRun[];
}

const base = import.meta.env.VITE_API_BASE?.replace(/\/$/, "") ?? "";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${base}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...init?.headers },
    });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Could not reach the InfraSentinel API at ${base || "the current origin"} (${reason}). Check that the backend is running and VITE_API_BASE is correct.`);
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: string } | null;
    throw new Error(body?.detail ?? `API request failed (${response.status} ${response.statusText})`);
  }
  return response.json() as Promise<T>;
}

export const api = {
  health: () => request<{
    status: string; database: string; environment: string; execution_enabled: boolean;
    policy_engine: string; prometheus: string;
  }>("/health"),
  overview: () => request<Overview>("/api/overview"),
  incidents: () => request<Incident[]>("/api/incidents"),
  incident: (id: string) => request<Incident>(`/api/incidents/${id}`),
  findings: () => request<Finding[]>("/api/findings"),
  audit: () => request<AuditEvent[]>("/api/audit"),
  auditVerify: () => request<{ chain_valid: boolean }>("/api/audit/verify"),
  policy: () => request<Record<string, unknown>>("/api/policy"),
  actions: () => request<Record<string, unknown>[]>("/api/actions"),
  approve: (id: string, actor: string, comment: string) =>
    request<Incident>(`/api/incidents/${id}/approve`, { method: "POST", body: JSON.stringify({ actor, comment }) }),
  reject: (id: string, actor: string, comment: string) =>
    request<Incident>(`/api/incidents/${id}/reject`, { method: "POST", body: JSON.stringify({ actor, comment }) }),
  execute: (id: string, actor: string, comment: string) =>
    request<Incident>(`/api/incidents/${id}/execute`, { method: "POST", body: JSON.stringify({ actor, comment }) }),
  killSwitch: (engaged: boolean, actor: string) =>
    request<{ kill_switch: boolean }>("/api/kill-switch", { method: "POST", body: JSON.stringify({ engaged, actor }) }),
  injectFault: (scenario: string, resource_id: string) =>
    request<{ change_event: string }>("/api/experiments/fault", { method: "POST", body: JSON.stringify({ scenario, resource_id }) }),
  runCycle: () => request<{ opened: string[]; signal_count: number }>("/api/experiments/cycle", { method: "POST" }),
  runExperiment: (scenario: string, resource_id: string, evaluation_cycles: number) =>
    request<ExperimentRun>("/api/experiments/run", {
      method: "POST", body: JSON.stringify({ scenario, resource_id, evaluation_cycles }),
    }),
  experimentRuns: () => request<ExperimentRun[]>("/api/experiments/runs"),
  experimentSummary: () => request<Record<string, unknown>>("/api/experiments/summary"),
  reset: () => request<{ reset: boolean }>("/api/experiments/reset", { method: "POST" }),
};
