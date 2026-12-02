import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
  Activity, ArrowDownRight, ArrowUpRight, Check, ChevronRight, CircleAlert,
  Command, Fingerprint, FlaskConical, LayoutDashboard, ListChecks, Radar,
  RotateCw, Shield, ShieldAlert, Sparkles, Workflow,
} from "lucide-react";
import { api, type AuditEvent, type Overview, type Incident } from "./lib/api";
import IncidentsView from "./pages/IncidentsView";
import FindingsView from "./pages/FindingsView";
import AuditView from "./pages/AuditView";
import ExperimentsView from "./pages/ExperimentsView";

type Tab = "overview" | "incidents" | "findings" | "audit" | "experiments";

const TABS: { id: Tab; label: string; icon: typeof LayoutDashboard }[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "incidents", label: "Incidents", icon: CircleAlert },
  { id: "findings", label: "Findings", icon: ShieldAlert },
  { id: "audit", label: "Audit trail", icon: Fingerprint },
  { id: "experiments", label: "Experiments", icon: Workflow },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [activity, setActivity] = useState<AuditEvent[]>([]);
  const [apiHealthy, setApiHealthy] = useState<boolean | null>(null);
  const [policyEngine, setPolicyEngine] = useState("unknown");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [switchBusy, setSwitchBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [health, ov, list, audit] = await Promise.all([
        api.health(), api.overview(), api.incidents(), api.audit(),
      ]);
      setApiHealthy(health.status === "healthy");
      setPolicyEngine(health.policy_engine);
      setOverview(ov);
      setIncidents(list);
      setActivity(audit.slice(0, 6));
      setError(null);
    } catch (e) {
      setApiHealthy(false);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 15000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const toggleKill = async () => {
    if (!overview || switchBusy) return;
    const engaged = !overview.kill_switch;
    const prompt = engaged
      ? "Engage the execution kill switch? Remediation execution will be halted."
      : "Release the execution kill switch? Policy-approved sandbox actions may execute.";
    if (!window.confirm(prompt)) return;
    setSwitchBusy(true);
    try {
      await api.killSwitch(engaged, "platform-engineer");
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSwitchBusy(false);
    }
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="#" onClick={(event) => { event.preventDefault(); setTab("overview"); }}>
          <span className="brand-mark"><Radar size={21} strokeWidth={2.2} /></span>
          <span className="brand-copy">
            <span className="brand-name">Infra<span>Sentinel</span></span>
            <span className="brand-sub">RELIABILITY &amp; SECURITY OPERATIONS</span>
          </span>
        </a>
        <div className="topbar-right">
          <span className="environment-tag"><span className="environment-dot" />{overview?.environment ?? "sandbox"} environment</span>
          <span className={`connection ${apiHealthy === true ? "connected" : apiHealthy === false ? "disconnected" : ""}`}>
            <span className="connection-dot" />{apiHealthy === true ? "API connected" : apiHealthy === false ? "API unavailable" : "Connecting"}
          </span>
          <button
            className={`kill-switch ${overview?.kill_switch ? "engaged" : ""}`}
            onClick={() => void toggleKill()}
            disabled={!overview || switchBusy}
            title="Stop or resume remediation execution"
          >
            <span className="switch-light" />
            {switchBusy ? "Updating…" : overview?.kill_switch ? "Execution halted" : "Execution enabled"}
          </button>
        </div>
      </header>

      <div className="workspace">
        <aside className="sidebar">
          <div className="workspace-label">OPERATIONS</div>
          <nav className="nav-list" aria-label="Main navigation">
            {TABS.map(({ id, label, icon: Icon }) => (
              <button key={id} className={`nav-item ${tab === id ? "active" : ""}`} onClick={() => setTab(id)}>
                <Icon size={17} />
                <span>{label}</span>
                {id === "incidents" && (overview?.awaiting_approval ?? 0) > 0 &&
                  <span className="nav-count">{overview?.awaiting_approval}</span>}
              </button>
            ))}
          </nav>
          <div className="sidebar-footer">
            <div className="sidebar-health-icon"><Shield size={16} /></div>
            <div><b>Policy guardrails</b><span>Enforced server-side</span></div>
            <Check size={15} className="guardrail-check" />
          </div>
        </aside>

        <main className="main-content">
          {error && (
            <div className="error-banner" role="alert">
              <CircleAlert size={17} />
              <div><b>{apiHealthy === false ? "Backend connection unavailable" : "Could not refresh data"}</b><span>{error}</span></div>
              <button onClick={() => void refresh()} aria-label="Retry connection"><RotateCw size={16} /> Retry</button>
            </div>
          )}
          {tab === "overview" && (
            <OverviewView overview={overview} incidents={incidents} activity={activity}
              loading={loading} policyEngine={policyEngine} onNavigate={setTab} onRefresh={() => void refresh()} />
          )}
          {tab === "incidents" && <IncidentsView incidents={incidents} onChanged={() => void refresh()} />}
          {tab === "findings" && <FindingsView />}
          {tab === "audit" && <AuditView />}
          {tab === "experiments" && <ExperimentsView onChanged={() => void refresh()} />}
        </main>
      </div>
    </div>
  );
}

function OverviewView({ overview, incidents, activity, loading, policyEngine, onNavigate, onRefresh }: {
  overview: Overview | null;
  incidents: Incident[];
  activity: AuditEvent[];
  loading: boolean;
  policyEngine: string;
  onNavigate: (tab: Tab) => void;
  onRefresh: () => void;
}) {
  const openIncidents = incidents.filter(i => !["resolved", "blocked"].includes(i.status));
  const criticalCount = incidents.filter(i => i.severity === "P1" && !["resolved", "blocked"].includes(i.status)).length;
  const health = overview?.infrastructure_health ?? "unknown";

  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" />INFRASTRUCTURE CONTROL PLANE</div>
          <h1>Operations overview</h1>
          <p>Reliability signals, security posture, and governed response in one place.</p>
        </div>
        <button className="button button-quiet" onClick={onRefresh}><RotateCw size={15} /> Refresh</button>
      </div>

      <section className={`health-banner health-${health}`}>
        <div className="health-icon">{health === "healthy" ? <Activity size={20} /> : <ShieldAlert size={20} />}</div>
        <div className="health-copy">
          <span>INFRASTRUCTURE HEALTH <span className="sandbox-note">· sandbox telemetry</span></span>
          <strong>{health === "unknown" ? "Awaiting telemetry" : health === "healthy" ? "All observed resources healthy" : "Attention required"}</strong>
          <small>{overview ? `${overview.healthy_resources} of ${overview.monitored_resources} resources within health thresholds` : "Connect to the API to load current state"}</small>
        </div>
        <HealthGauge healthy={overview?.healthy_resources} monitored={overview?.monitored_resources} />
        <div className="health-meta">
          <span className={`health-state ${health}`}><i />{health}</span>
          <span>Execution {overview?.kill_switch ? "halted" : "enabled"}</span>
        </div>
      </section>

      <section className="metric-grid" aria-label="Operational summary">
        <MetricCard label="Open incidents" value={overview?.open_incidents} icon={<CircleAlert size={17} />}
          accent="blue" detail={`${criticalCount} critical`} onClick={() => onNavigate("incidents")} loading={loading} />
        <MetricCard label="Needs approval" value={overview?.awaiting_approval} icon={<ListChecks size={17} />}
          accent="amber" detail="Human decision required" onClick={() => onNavigate("incidents")} loading={loading} />
        <MetricCard label="Open findings" value={overview?.open_findings} icon={<ShieldAlert size={17} />}
          accent="violet" detail="Security & configuration" onClick={() => onNavigate("findings")} loading={loading} />
        <MetricCard label="Monitored resources" value={overview?.monitored_resources} icon={<Command size={17} />}
          accent="cyan" detail="Sandbox inventory" onClick={() => onNavigate("experiments")} loading={loading} />
      </section>

      <div className="content-grid">
        <section className="surface telemetry-panel">
          <div className="section-heading">
            <div><span className="section-kicker">RESOURCE TELEMETRY</span><h2>CPU utilization</h2></div>
            <span className="live-label"><i /> CURRENT OBSERVATIONS</span>
          </div>
          <p className="section-description">Latest sandbox adapter readings. This is simulated infrastructure telemetry, not a live cloud account.</p>
          {!overview?.cpu_observations.length ? (
            <EmptyState loading={loading} text="No resource observations available." />
          ) : (
            <div className="resource-list">
              {overview.cpu_observations.map(resource => (
                <div className="resource-row" key={resource.resource_id}>
                  <span className="resource-name"><i className={resource.healthy && resource.cpu_percent < 85 ? "resource-ok" : "resource-warn"} />{resource.resource_id}</span>
                  <div className="meter"><span className={resource.cpu_percent >= 85 ? "over-threshold" : ""} style={{ width: `${Math.min(resource.cpu_percent, 100)}%` }} /></div>
                  <span className={`meter-value ${resource.cpu_percent >= 85 ? "over-threshold" : ""}`}>{resource.cpu_percent.toFixed(0)}<small>%</small></span>
                </div>
              ))}
              <div className="threshold-note"><span /> 85% attention threshold</div>
            </div>
          )}
        </section>

        <section className="surface adapter-panel">
          <div className="section-heading">
            <div><span className="section-kicker">INTEGRATIONS</span><h2>Adapter status</h2></div>
            <span className="adapter-count">{overview?.adapters.filter(a => a.status === "active").length ?? "—"} active</span>
          </div>
          <div className="adapter-list">
            {(overview?.adapters ?? []).map(adapter => (
              <div className="adapter-row" key={adapter.name}>
                <span className="adapter-icon"><Command size={15} /></span>
                <span className="adapter-name">{adapter.name}</span>
                <span className={`adapter-status ${adapter.status}`}>{adapter.status.replace("_", " ")}</span>
              </div>
            ))}
            {!overview && <EmptyState loading={loading} text="Adapter status unavailable." />}
          </div>
          <div className="policy-note"><Shield size={14} /><span>Remediation is restricted to the sandbox adapter.</span></div>
        </section>
      </div>

      <div className="insight-grid">
        <section className="surface insight-panel">
          <div className="section-heading">
            <div><span className="section-kicker">INCIDENT POSTURE</span><h2>Severity distribution</h2></div>
            <button className="text-link" onClick={() => onNavigate("incidents")}>Investigate <ChevronRight size={14} /></button>
          </div>
          <SeverityDistribution counts={overview?.incident_severity_counts} loading={loading} />
        </section>
        <section className="surface insight-panel">
          <div className="section-heading">
            <div><span className="section-kicker">SECURITY POSTURE</span><h2>Finding categories</h2></div>
            <button className="text-link" onClick={() => onNavigate("findings")}>Review <ChevronRight size={14} /></button>
          </div>
          <FindingDistribution counts={overview?.finding_category_counts} loading={loading} />
        </section>
        <section className="surface insight-panel pipeline-panel">
          <div className="section-heading">
            <div><span className="section-kicker">GOVERNED RESPONSE</span><h2>Response pipeline</h2></div>
            <span className="policy-engine-tag">{policyEngine === "opa" ? "OPA POLICY" : "LOCAL POLICY"}</span>
          </div>
          <ResponsePipeline counts={overview?.incident_status_counts} loading={loading} />
          <p className="pipeline-caption">Detection → correlation → policy → approval → execution → verification. Counts show current incidents at each recorded lifecycle state.</p>
        </section>
      </div>

      <div className="content-grid lower-grid">
        <section className="surface incident-panel">
          <div className="section-heading">
            <div><span className="section-kicker">TRIAGE QUEUE</span><h2>Incident activity</h2></div>
            <button className="text-link" onClick={() => onNavigate("incidents")}>All incidents <ChevronRight size={14} /></button>
          </div>
          {openIncidents.length === 0 ? (
            <EmptyState loading={loading} text="No open incidents. Run a sandbox experiment to exercise detection." />
          ) : (
            <div className="compact-incident-list">
              {openIncidents.slice(0, 5).map(incident => (
                <button className="compact-incident" key={incident.id} onClick={() => onNavigate("incidents")}>
                  <span className={`severity-mark ${incident.severity.toLowerCase()}`}>{incident.severity}</span>
                  <span className="compact-incident-copy"><b>{incident.title}</b><small>{incident.resource_id} · {formatTime(incident.detected_at)}</small></span>
                  <span className={`status-pill ${incident.status}`}>{incident.status.replace(/_/g, " ")}</span>
                  <ChevronRight size={15} />
                </button>
              ))}
            </div>
          )}
        </section>

        <section className="surface activity-panel">
          <div className="section-heading">
            <div><span className="section-kicker">ACCOUNTABILITY</span><h2>Recent activity</h2></div>
            <button className="text-link" onClick={() => onNavigate("audit")}>Audit trail <ChevronRight size={14} /></button>
          </div>
          {activity.length === 0 ? (
            <EmptyState loading={loading} text="No audit events recorded yet." />
          ) : (
            <ol className="activity-list">
              {activity.slice(0, 5).map(event => (
                <li key={event.id}>
                  <span className="activity-marker"><Sparkles size={12} /></span>
                  <span className="activity-copy"><b>{event.event.replace(/_/g, " ")}</b><small>{event.actor} · {event.target}</small></span>
                  <time>{formatTime(event.timestamp)}</time>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>

      <section className="surface experiment-summary">
        <div className="section-heading">
          <div><span className="section-kicker">RESEARCH ACTIVITY</span><h2>Experiment runs</h2></div>
          <button className="text-link" onClick={() => onNavigate("experiments")}>Experiment harness <ChevronRight size={14} /></button>
        </div>
        <div className="experiment-summary-body">
          <div className="experiment-total"><FlaskConical size={18} /><b>{overview?.experiment_runs_recorded ?? 0}</b><span>InfraSentinel arm C runs recorded</span></div>
          <div className="experiment-history">
            {!overview?.recent_experiment_runs.length ? (
              <EmptyState loading={loading} text="No experiment executions recorded. Baseline arms A and B have not been executed in this prototype." />
            ) : overview.recent_experiment_runs.map(run => (
              <div className="experiment-history-row" key={run.id}>
                <span className={`run-state ${run.status}`}>{run.status.replace(/_/g, " ")}</span>
                <span className="run-scenario"><b>{run.scenario}</b> {run.target}</span>
                <span className="run-metric">{run.detection_latency_seconds === null ? "Not detected" : `${run.detection_latency_seconds.toFixed(2)}s to detect`}</span>
                <time>{formatTime(run.started_at)}</time>
              </div>
            ))}
          </div>
        </div>
        <p className="research-integrity-note">No cross-arm comparisons or research claims are reported until observed repetitions meet the protocol minimum (Arm A: 10; automated arms: 20).</p>
      </section>

      <footer className="page-footnote">
        <span><Fingerprint size={13} /> Audit chain {overview?.audit_chain_valid ? "verified" : overview ? "verification failed" : "unavailable"}</span>
        <span><span className="footnote-divider" /> Sandbox mode · no external infrastructure is modified</span>
        {criticalCount > 0 ? <span className="footnote-alert"><ArrowUpRight size={13} /> {criticalCount} P1 requiring attention</span>
          : <span className="footnote-ok"><ArrowDownRight size={13} /> No critical incidents</span>}
      </footer>
    </>
  );
}

function HealthGauge({ healthy, monitored }: { healthy?: number; monitored?: number }) {
  const circumference = 2 * Math.PI * 37;
  const ratio = monitored ? Math.max(0, Math.min(healthy ?? 0, monitored)) / monitored : 0;
  const label = healthy === undefined || monitored === undefined ? "—" : `${healthy}/${monitored}`;

  return (
    <div className="health-gauge" role="img" aria-label={`${label} monitored resources healthy`}>
      <svg viewBox="0 0 100 100" aria-hidden="true">
        <circle className="health-gauge-track" cx="50" cy="50" r="37" />
        <circle className="health-gauge-value" cx="50" cy="50" r="37"
          strokeDasharray={`${circumference * ratio} ${circumference}`} />
      </svg>
      <span><b>{label}</b><small>HEALTHY</small></span>
    </div>
  );
}

function MetricCard({ label, value, icon, accent, detail, onClick, loading }: {
  label: string; value?: number; icon: ReactNode; accent: string; detail: string;
  onClick: () => void; loading: boolean;
}) {
  return (
    <button className={`metric-card accent-${accent}`} onClick={onClick}>
      <div className="metric-top"><span>{label}</span><span className="metric-icon">{icon}</span></div>
      <strong>{loading ? <span className="skeleton-value" /> : value ?? "—"}</strong>
      <small>{detail}</small>
    </button>
  );
}

function EmptyState({ loading, text }: { loading: boolean; text: string }) {
  return <div className="empty-state">{loading ? <span className="loading-dot" /> : <Activity size={17} />}<span>{loading ? "Loading operational data…" : text}</span></div>;
}

function SeverityDistribution({ counts, loading }: { counts?: Record<string, number>; loading: boolean }) {
  const rows = [
    { key: "P1", label: "Critical", color: "var(--red)" },
    { key: "P2", label: "High", color: "var(--amber)" },
    { key: "P3", label: "Moderate", color: "var(--blue)" },
    { key: "P4", label: "Low", color: "var(--subtle)" },
  ];
  const total = rows.reduce((sum, row) => sum + (counts?.[row.key] ?? 0), 0);
  let offset = 0;
  const circumference = 2 * Math.PI * 37;
  return (
    <div className="distribution-layout">
      <div className={`donut-chart ${total ? "" : "is-empty"}`} aria-label={`Open incident severity: ${total} incidents`}>
        <svg viewBox="0 0 100 100" role="img">
          <circle className="donut-track" cx="50" cy="50" r="37" />
          {total > 0 && rows.map(row => {
            const value = counts?.[row.key] ?? 0;
            const length = circumference * value / total;
            const dashOffset = -offset;
            offset += length;
            return value ? <circle key={row.key} className="donut-segment" cx="50" cy="50" r="37"
              stroke={row.color} strokeDasharray={`${length} ${circumference - length}`} strokeDashoffset={dashOffset} /> : null;
          })}
        </svg>
        <div className="donut-center"><b>{loading ? "—" : total}</b><span>OPEN</span></div>
      </div>
      <div className="distribution-legend">
        {rows.map(row => (
          <div className="legend-row" key={row.key}><i style={{ background: row.color }} /><span>{row.label}</span><b>{loading ? "—" : counts?.[row.key] ?? 0}</b></div>
        ))}
        {!loading && total === 0 && <span className="chart-empty-note">No active incidents · detection standing by</span>}
      </div>
    </div>
  );
}

function FindingDistribution({ counts, loading }: { counts?: Record<string, number>; loading: boolean }) {
  const categories = [
    { key: "security", label: "Security", color: "var(--violet)" },
    { key: "drift", label: "Configuration drift", color: "var(--cyan)" },
  ];
  const total = categories.reduce((sum, row) => sum + (counts?.[row.key] ?? 0), 0);
  return (
    <div className="finding-chart">
      {categories.map(row => {
        const value = counts?.[row.key] ?? 0;
        const share = total ? value / total * 100 : 0;
        return (
          <div className="finding-category" key={row.key}>
            <div className="finding-category-top"><span><i style={{ background: row.color }} />{row.label}</span><b>{loading ? "—" : value}</b></div>
            <div className="finding-track"><span style={{ width: `${share}%`, background: row.color }} /></div>
            <small>{loading ? "Loading" : total ? `${share.toFixed(0)}% of open findings` : "No open findings detected"}</small>
          </div>
        );
      })}
      <div className="finding-footnote"><Shield size={13} /> Findings represent active sandbox security and drift analysis.</div>
    </div>
  );
}

function ResponsePipeline({ counts, loading }: { counts?: Record<string, number>; loading: boolean }) {
  const stages = [
    { key: "detected", label: "Detected" },
    { key: "investigating", label: "Correlated" },
    { key: "awaiting_approval", label: "Approval" },
    { key: "approved", label: "Approved" },
    { key: "remediating", label: "Executing" },
    { key: "resolved", label: "Verified" },
    { key: "blocked", label: "Blocked" },
  ];
  const max = Math.max(1, ...stages.map(stage => counts?.[stage.key] ?? 0));
  return (
    <div className="pipeline-stages">
      {stages.map((stage, index) => {
        const count = counts?.[stage.key] ?? 0;
        return (
          <div className={`pipeline-stage ${count ? "has-events" : ""}`} key={stage.key}>
            <span className="pipeline-stage-index">{String(index + 1).padStart(2, "0")}</span>
            <span className="pipeline-stage-label">{stage.label}</span>
            <span className="pipeline-track"><i style={{ width: `${loading ? 0 : count ? Math.max(12, count / max * 100) : 0}%` }} /></span>
            <b>{loading ? "—" : count}</b>
          </div>
        );
      })}
    </div>
  );
}

function formatTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown time" : date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
