import { useEffect, useState } from "react";
import { api, type AuditEvent } from "../lib/api";
import { Fingerprint, RotateCw, Search } from "lucide-react";

export default function AuditView() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const load = async () => {
      try {
        setEvents(await api.audit());
        setChainValid((await api.auditVerify()).chain_valid);
        setError(null);
      } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
      finally { setLoading(false); }
    };
    void load();
    const timer = setInterval(() => void load(), 15000);
    return () => clearInterval(timer);
  }, []);

  const shown = events.filter(e =>
    !query || `${e.actor} ${e.event} ${e.target} ${e.detail}`.toLowerCase().includes(query.toLowerCase()));

  return (
    <>
      <div className="page-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" />ACCOUNTABILITY</div><h1>Audit trail</h1>
          <p>Append-only event history for decisions, policy outcomes, and operational changes.</p></div>
        <span className={`chain ${chainValid ? "ok" : chainValid === false ? "bad" : ""}`}>
          <Fingerprint size={15} />{chainValid === null ? "Verifying chain" : chainValid ? "Chain verified" : "Integrity check failed"}
        </span>
      </div>
      {error && <div className="error-banner" role="alert"><Fingerprint size={16} /><span>{error}</span><button onClick={() => { setLoading(true); Promise.all([api.audit(), api.auditVerify()]).then(([log, verify]) => { setEvents(log); setChainValid(verify.chain_valid); setError(null); }).catch(e => setError(e instanceof Error ? e.message : String(e))).finally(() => setLoading(false)); }}><RotateCw size={14} /> Retry</button></div>}
      <label className="search-wrap audit-search"><Search size={16} /><input className="search" value={query} onChange={e => setQuery(e.target.value)}
             placeholder="Search audit trail (read-only)" />
      </label>
      {shown.length === 0 && <div className="surface section-empty">{loading ? <span className="loading-dot" /> : <Fingerprint size={20} />}<b>{loading ? "Loading audit records…" : error ? "Audit history unavailable" : "No matching audit events"}</b><span>{loading ? "Retrieving the current hash-chained log." : error ? "The API request failed; retry when the backend is available." : "Try another search or run a sandbox experiment."}</span></div>}
      {shown.length > 0 && <div className="table-wrap"><table className="table">
        <thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Target</th><th>Detail</th><th>Hash</th></tr></thead>
        <tbody>
          {shown.map(e => (
            <tr key={e.id}>
              <td><time>{new Date(e.timestamp).toLocaleTimeString()}</time></td>
              <td>{e.actor}</td>
              <td><code>{e.event}</code></td>
              <td><code>{e.target}</code></td>
              <td>{e.detail}</td>
              <td className="hash">{e.hash.slice(0, 12)}…</td>
            </tr>
          ))}
        </tbody>
      </table></div>}
    </>
  );
}
