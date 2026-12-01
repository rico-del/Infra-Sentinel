import { useEffect, useState } from "react";
import { api, type Finding } from "../lib/api";

export default function FindingsView() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [category, setCategory] = useState<string>("");

  useEffect(() => {
    const load = () => api.findings().then(setFindings).catch(() => {});
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);

  const shown = category ? findings.filter(f => f.category === category) : findings;

  return (
    <div>
      <div className="filter">
        <button className={!category ? "active" : ""} onClick={() => setCategory("")}>All ({findings.length})</button>
        <button className={category === "security" ? "active" : ""} onClick={() => setCategory("security")}>Security</button>
        <button className={category === "drift" ? "active" : ""} onClick={() => setCategory("drift")}>Drift</button>
      </div>
      {shown.length === 0 && <p className="empty">No findings. Run a cycle in the Experiments tab.</p>}
      <table className="table">
        <thead><tr><th>Check</th><th>Area</th><th>Resource</th><th>Severity</th><th>Detail</th></tr></thead>
        <tbody>
          {shown.map(f => (
            <tr key={f.id} className={`sev-${f.severity}`}>
              <td><code>{f.check_id}</code></td>
              <td>{f.benchmark_area}</td>
              <td><code>{f.resource_id}</code></td>
              <td><span className={`badge ${f.severity}`}>{f.severity}</span></td>
              <td><b>{f.title}</b> — {f.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
