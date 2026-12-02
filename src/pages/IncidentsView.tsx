import { useMemo, useState } from "react";
import { Check, CircleAlert, ChevronDown, ChevronRight, Search } from "lucide-react";
import { api, type Incident } from "../lib/api";

export default function IncidentsView({ incidents, onChanged }: { incidents: Incident[]; onChanged: () => void }) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const shown = useMemo(() => incidents.filter(incident => {
    const matchesText = !query || `${incident.title} ${incident.resource_id} ${incident.summary}`.toLowerCase().includes(query.toLowerCase());
    return matchesText && (!severity || incident.severity === severity) && (!status || incident.status === status);
  }), [incidents, query, severity, status]);

  return (
    <>
      <div className="page-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" />RESPONSE WORKFLOW</div><h1>Incidents</h1>
          <p>Investigate correlated events and follow policy-governed remediation through verification.</p></div>
        <span className="heading-count">{incidents.length} total</span>
      </div>
      <div className="incident-filters">
        <label className="search-wrap"><Search size={16} /><input className="search" value={query} onChange={e => setQuery(e.target.value)} placeholder="Search incidents, resources…" aria-label="Search incidents" /></label>
        <select value={severity} onChange={e => setSeverity(e.target.value)} aria-label="Filter by severity">
          <option value="">All severities</option>{["P1", "P2", "P3", "P4"].map(value => <option key={value}>{value}</option>)}
        </select>
        <select value={status} onChange={e => setStatus(e.target.value)} aria-label="Filter by status">
          <option value="">All statuses</option>{[...new Set(incidents.map(i => i.status))].sort().map(value => <option key={value} value={value}>{value.replace(/_/g, " ")}</option>)}
        </select>
      </div>
      <div className="incident-list">
        {incidents.length === 0 && <div className="surface section-empty"><CircleAlert size={20} /><b>No incidents detected</b><span>Run a sandbox experiment to exercise the detection and correlation pipeline.</span></div>}
        {incidents.length > 0 && shown.length === 0 && <div className="surface section-empty"><b>No matching incidents</b><span>Try adjusting the search or filters.</span></div>}
        {shown.map(i => <IncidentCard key={i.id} incident={i} onChanged={onChanged} />)}
      </div>
    </>
  );
}

function IncidentCard({ incident, onChanged }: { incident: Incident; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [comment, setComment] = useState("");
  const [actor, setActor] = useState("approver-1");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true); setError(null);
    try { await fn(); onChanged(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  const remediation = incident.remediation;
  const awaiting = incident.status === "awaiting_approval";
  const approved = incident.status === "approved";

  return (
    <article className={`incident sev-${incident.severity}`}>
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="incident-head">
        <span className={`badge ${incident.severity}`}>{incident.severity}</span>
        <span className={`kind-chip ${incident.kind}`}>{incident.kind}</span>
        <span className="incident-title">{incident.title}</span>
        <span className={`status ${incident.status}`}>{incident.status.replace("_", " ")}</span>
        {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
      </button>
      <p className="summary">{incident.summary}</p>
      {open && (
        <div className="detail">
          <div className="incident-context">
            <span><small>AFFECTED RESOURCE</small><code>{incident.resource_id}</code></span>
            <span><small>ENVIRONMENT</small><code>{incident.environment}</code></span>
            <span><small>DETECTED</small><time>{new Date(incident.detected_at).toLocaleString()}</time></span>
          </div>
          <LifecycleStepper incident={incident} />
          <section>
            <h4>Ranked hypotheses</h4>
            <ol className="hypotheses">
              {incident.hypotheses.map((h, idx) => (
                <li key={idx}>
                  <b>{Math.round(h.score * 100)}%</b> {h.cause}
                  <ul>{h.evidence.map((e, j) => <li key={j} className="evidence">{e}</li>)}</ul>
                </li>
              ))}
            </ol>
          </section>
          {remediation && (
            <section>
              <h4>Proposed remediation</h4>
              <p>
                <span className={`badge risk-${remediation.action.risk}`}>{remediation.action.risk}</span>{" "}
                {remediation.action.title} <code>{JSON.stringify(remediation.action.parameters)}</code>
              </p>
              <p className="policy">
                Policy: <b>{remediation.decision.outcome}</b> &middot; dry-run{" "}
                {remediation.dry_run_passed ? "passed" : "not run / failed"}
                {remediation.decision.failed_checks.length > 0 &&
                  <> &middot; failed: {remediation.decision.failed_checks.join(", ")}</>}
              </p>
              {remediation.decision.reasons.length > 0 &&
                <ul className="policy-reasons">{remediation.decision.reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul>}
              <p className="policy">Execution is sandbox-scoped; successful execution is followed by a recovery verification.</p>
            </section>
          )}
          <section>
            <h4>Timeline</h4>
            <ul className="timeline">
              {incident.timeline.map((t, idx) => (
                <li key={idx}><time>{new Date(t.timestamp).toLocaleTimeString()}</time> {t.event}</li>
              ))}
            </ul>
          </section>
          {incident.verification_result && (
            <section><h4>Verification</h4><code>{incident.verification_result}</code></section>
          )}
          {(awaiting || approved) && (
            <section className="decide">
              <h4>{awaiting ? "Approval decision" : "Execute remediation"}</h4>
              <input value={actor} onChange={e => setActor(e.target.value)} placeholder="actor" />
              <textarea value={comment} onChange={e => setComment(e.target.value)}
                        placeholder="Comment is required on every decision" maxLength={500} />
              <div className="buttons">
                {awaiting && (
                  <>
                    <button disabled={busy || comment.length < 3}
                            onClick={() => act(() => api.approve(incident.id, actor, comment))}>Approve</button>
                    <button className="danger" disabled={busy || comment.length < 3}
                            onClick={() => act(() => api.reject(incident.id, actor, comment))}>Reject</button>
                  </>
                )}
                {approved && remediation && remediation.decision.outcome !== "block" && (
                  <button disabled={busy || comment.length < 3}
                          onClick={() => {
                            if (window.confirm(`Execute “${remediation.action.title}” against ${incident.resource_id} in the sandbox?`)) {
                              void act(() => api.execute(incident.id, actor, comment));
                            }
                          }}>Execute remediation</button>
                )}
              </div>
            </section>
          )}
          {error && <p className="error">{error}</p>}
        </div>
      )}
    </article>
  );
}

function LifecycleStepper({ incident }: { incident: Incident }) {
  const stages = [
    { key: "detection", label: "Detection", done: true },
    { key: "correlation", label: "Correlation", done: incident.hypotheses.length > 0 },
    { key: "recommendation", label: "Recommendation", done: Boolean(incident.remediation) },
    { key: "policy", label: "Policy", done: Boolean(incident.remediation?.decision) },
    {
      key: "approval",
      label: incident.remediation?.decision.outcome === "auto_approve" ? "Auto-approved" : "Approval",
      done: incident.remediation?.decision.outcome === "auto_approve" ||
        ["approved", "remediating", "resolved", "escalated"].includes(incident.status),
    },
    { key: "execution", label: "Execution", done: ["remediating", "resolved", "escalated"].includes(incident.status) },
    { key: "verification", label: "Verification", done: Boolean(incident.verification_result) },
  ];
  const activeStage = incident.status === "awaiting_approval" ? "approval"
    : incident.status === "approved" ? "execution"
      : incident.status === "remediating" ? "verification"
        : incident.status === "resolved" ? "verification"
          : incident.status === "blocked" ? "policy"
            : incident.status === "escalated" ? "verification" : "correlation";
  return (
    <section className="lifecycle-section" aria-label="Incident response lifecycle">
      <h4>Response lifecycle</h4>
      <ol className="lifecycle-stepper">
        {stages.map((stage, index) => {
          const done = stage.done;
          const active = !done && stage.key === activeStage;
          return (
            <li className={`${done ? "done" : ""} ${active ? "current" : ""}`} key={stage.key}>
              <span className="lifecycle-node">{done ? <Check size={11} /> : index + 1}</span>
              <span>{stage.label}</span>
              {index < stages.length - 1 && <i className="lifecycle-connector" />}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
