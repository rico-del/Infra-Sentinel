import { useEffect, useState } from "react";
import { api, type AuditEvent } from "../lib/api";

export default function AuditView() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  const [query, setQuery] = useState("");

  useEffect(() => {
    const load = async () => {
      try {
        setEvents(await api.audit());
        setChainValid((await api.auditVerify()).chain_valid);
      } catch { /* API down */ }
    };
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);

  const shown = events.filter(e =>
    !query || `${e.actor} ${e.event} ${e.target} ${e.detail}`.toLowerCase().includes(query.toLowerCase()));

  return (
    <div>
      <p>
        <span className={`chain ${chainValid ? "ok" : "bad"}`}>
          hash chain: {chainValid === null ? "checking" : chainValid ? "valid — tampering would be detectable" : "TAMPERED"}
        </span>
      </p>
      <input className="search" value={query} onChange={e => setQuery(e.target.value)}
             placeholder="Search audit trail (read-only)" />
      <table className="table">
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
      </table>
    </div>
  );
}
