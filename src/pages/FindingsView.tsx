import { useEffect, useState } from "react";
import { api, type Finding } from "../lib/api";
import { ChevronDown, ChevronRight, RotateCw, Search, ShieldAlert } from "lucide-react";

export default function FindingsView() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [category, setCategory] = useState<string>("");
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const load = () => api.findings().then(data => { setFindings(data); setError(null); })
      .catch(e => setError(e instanceof Error ? e.message : String(e))).finally(() => setLoading(false));
    void load();
    const timer = setInterval(() => void load(), 15000);
    return () => clearInterval(timer);
  }, []);

  const shown = findings.filter(f =>
    (!category || f.category === category) &&
    (!query || `${f.title} ${f.resource_id} ${f.detail} ${f.check_id}`.toLowerCase().includes(query.toLowerCase())));

  return (
    <>
      <div className="page-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" />SECURITY POSTURE</div><h1>Findings</h1>
          <p>Configuration and security checks from the active sandbox analysis cycle.</p></div>
        <span className="heading-count">{findings.filter(f => f.status === "open").length} open</span>
      </div>
      <div className="filter">
        <button className={!category ? "active" : ""} onClick={() => setCategory("")}>All ({findings.length})</button>
        <button className={category === "security" ? "active" : ""} onClick={() => setCategory("security")}>Security</button>
        <button className={category === "drift" ? "active" : ""} onClick={() => setCategory("drift")}>Drift</button>
        <label className="search-wrap"><Search size={16} /><input className="search" value={query} onChange={e => setQuery(e.target.value)} placeholder="Search findings…" aria-label="Search findings" /></label>
      </div>
      {error && <div className="error-banner" role="alert"><ShieldAlert size={16} /><span>{error}</span><button onClick={() => { setLoading(true); api.findings().then(setFindings).catch(e => setError(e instanceof Error ? e.message : String(e))).finally(() => setLoading(false)); }}><RotateCw size={14} /> Retry</button></div>}
      {shown.length === 0 && <div className="surface section-empty">{loading ? <span className="loading-dot" /> : <ShieldAlert size={20} />}<b>{loading ? "Loading findings…" : error ? "Findings are unavailable" : "No findings match"}</b><span>{loading ? "Requesting current analysis results." : error ? "The API request failed; retry when the backend is available." : "No findings. Run a cycle in the Experiments tab."}</span></div>}
      {shown.length > 0 && <div className="finding-list">
        {shown.map(f => <FindingCard key={f.id} finding={f} />)}
      </div>}
    </>
  );
}

function FindingCard({ finding }: { finding: Finding }) {
  const [expanded, setExpanded] = useState(false);
  return (
    <article className={`surface finding-card sev-${finding.severity}`}>
      <button className="finding-card-head" aria-expanded={expanded} onClick={() => setExpanded(value => !value)}>
        <span className={`badge ${finding.severity}`}>{finding.severity}</span>
        <span className={`finding-category-tag ${finding.category}`}>{finding.category}</span>
        <span className="finding-title"><b>{finding.title}</b><small>{finding.check_id} · {finding.benchmark_area}</small></span>
        <code>{finding.resource_id}</code>
        <span className={`finding-status ${finding.status}`}>{finding.status}</span>
        {expanded ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
      </button>
      <p className="finding-detail">{finding.detail}</p>
      {expanded && <div className="finding-evidence">
        <div><small>OBSERVED EVIDENCE</small><p>{finding.detail}</p></div>
        <div className="finding-recommendation"><small>RECOMMENDED CORRECTION</small><p>{finding.recommendation}</p></div>
        <footer><span>{finding.environment} environment</span><time>Detected {new Date(finding.detected_at).toLocaleString()}</time><span>Source: {finding.category === "drift" ? "Terraform state comparison" : "Security rule analysis"}</span></footer>
      </div>}
    </article>
  );
}
