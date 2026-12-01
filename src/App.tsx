import { useCallback, useEffect, useState } from "react";
import { api, type Overview, type Incident } from "./lib/api";
import IncidentsView from "./pages/IncidentsView";
import FindingsView from "./pages/FindingsView";
import AuditView from "./pages/AuditView";
import ExperimentsView from "./pages/ExperimentsView";

type Tab = "incidents" | "findings" | "audit" | "experiments";

const TABS: { id: Tab; label: string }[] = [
  { id: "incidents", label: "Incidents" },
  { id: "findings", label: "Findings" },
  { id: "audit", label: "Audit" },
  { id: "experiments", label: "Experiments" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("incidents");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [ov, list] = await Promise.all([api.overview(), api.incidents()]);
      setOverview(ov); setIncidents(list); setError(null);
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, []);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [refresh]);

  const toggleKill = async () => {
    if (!overview) return;
    await api.killSwitch(!overview.kill_switch, "platform-engineer");
    refresh();
  };

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand-name">InfraSentinel</span>
          <span className="brand-sub">policy-controlled incident response</span>
        </div>
        {overview && (
          <div className="stats">
            <Stat label="Open" value={overview.open_incidents} />
            <Stat label="Awaiting approval" value={overview.awaiting_approval} tone="warn" />
            <Stat label="Findings" value={overview.open_findings} />
            <Stat label="Adapters" value={overview.adapters.length} />
            <span className={`chain ${overview.audit_chain_valid ? "ok" : "bad"}`}>
              audit chain {overview.audit_chain_valid ? "valid" : "TAMPERED"}
            </span>
            <button className={`kill ${overview.kill_switch ? "engaged" : ""}`} onClick={toggleKill}>
              {overview.kill_switch ? "KILL SWITCH ENGAGED" : "Kill switch"}
            </button>
          </div>
        )}
      </header>
      {error && <div className="banner error">API unreachable: {error}</div>}
      <nav className="tabs">
        {TABS.map(t => (
          <button key={t.id} className={tab === t.id ? "active" : ""} onClick={() => setTab(t.id)}>
            {t.label}{t.id === "incidents" && overview?.awaiting_approval ? ` (${overview.awaiting_approval})` : ""}
          </button>
        ))}
      </nav>
      <main>
        {tab === "incidents" && <IncidentsView incidents={incidents} onChanged={refresh} />}
        {tab === "findings" && <FindingsView />}
        {tab === "audit" && <AuditView />}
        {tab === "experiments" && <ExperimentsView onChanged={refresh} />}
      </main>
    </div>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: "warn" }) {
  return <span className={`stat ${tone ?? ""}`}><b>{value}</b> {label}</span>;
}
