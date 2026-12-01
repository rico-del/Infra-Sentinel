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
  detail: string; status: string; detected_at: string;
}
export interface AuditEvent { id: string; timestamp: string; actor: string; event: string; target: string; detail: string; previous_hash: string; hash: string }
export interface Overview {
  open_incidents: number; awaiting_approval: number; open_findings: number;
  adapters: { name: string; status: string }[]; kill_switch: boolean; audit_chain_valid: boolean;
}

const base = "http://localhost:8000";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${base}${path}`, {
    headers: { "Content-Type": "application/json" }, ...init,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error((body as { detail?: string }).detail ?? response.statusText);
  }
  return response.json() as Promise<T>;
}

export const api = {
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
  reset: () => request<{ reset: boolean }>("/api/experiments/reset", { method: "POST" }),
};
