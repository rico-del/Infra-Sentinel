import { useState } from "react";
import { api, type Incident } from "../lib/api";

export default function IncidentsView({ incidents, onChanged }: { incidents: Incident[]; onChanged: () => void }) {
  return (
    <div className="incident-list">
      {incidents.length === 0 && <p className="empty">No incidents yet. Inject a fault from the Experiments tab.</p>}
      {incidents.map(i => <IncidentCard key={i.id} incident={i} onChanged={onChanged} />)}
    </div>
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
      <header onClick={() => setOpen(!open)} className="incident-head">
        <span className={`badge ${incident.severity}`}>{incident.severity}</span>
        <span className={`badge kind-${incident.kind}`}>{incident.kind}</span>
        <h3>{incident.title}</h3>
        <span className={`status ${incident.status}`}>{incident.status.replace("_", " ")}</span>
      </header>
      <p className="summary">{incident.summary}</p>
      {open && (
        <div className="detail">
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
                {approved && !remediation?.decision.outcome.includes("auto") && (
                  <button disabled={busy || comment.length < 3}
                          onClick={() => act(() => api.execute(incident.id, actor, comment))}>Execute</button>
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
