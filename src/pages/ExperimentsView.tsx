import { useCallback, useEffect, useState } from "react";
import { api, type ExperimentRun } from "../lib/api";
import { AlertTriangle, CheckCircle2, FlaskConical, RotateCw, ShieldCheck } from "lucide-react";

// Experiment harness for the Table 3 fault-injection scenarios.
const SCENARIOS = [
  { id: "E1", label: "CPU saturation", description: "Sustained compute pressure; detection requires three evaluation windows.", targets: ["web-01", "web-02"] },
  { id: "E2", label: "Service failure", description: "Service health failure with a correlated application signal.", targets: ["api-01"] },
  { id: "E3", label: "Configuration drift", description: "Out-of-band capacity change detected against declared state.", targets: ["web-asg"] },
  { id: "E4", label: "Insecure configuration", description: "Security group ingress widened beyond the declared baseline.", targets: ["sg-web-public"] },
  { id: "E5", label: "Failed deployment", description: "Deployment-associated CPU saturation for correlation testing.", targets: ["web-01", "web-02"] },
  { id: "E6", label: "Remediation workflow", description: "Exercises the selected resource's current state through a detection cycle.", targets: ["api-01"] },
];

export default function ExperimentsView({ onChanged }: { onChanged: () => void }) {
  const [scenario, setScenario] = useState("E1");
  const [resource, setResource] = useState("web-01");
  const [cycles, setCycles] = useState(3);
  const [runs, setRuns] = useState<ExperimentRun[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadRuns = useCallback(async () => {
    try { setRuns(await api.experimentRuns()); setError(null); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, []);
  useEffect(() => { void loadRuns(); }, [loadRuns]);

  const selectedScenario = SCENARIOS.find(s => s.id === scenario) ?? SCENARIOS[0];

  const inject = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.runExperiment(scenario, resource, cycles);
      await loadRuns();
      onChanged();
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setError(message);
    }
    finally { setBusy(false); }
  };

  const reset = async () => {
    if (!window.confirm("Reset the sandbox to its declared baseline? Current sandbox incidents and findings will be cleared; audit history is retained.")) return;
    setBusy(true);
    setError(null);
    try { await api.reset();
      onChanged();
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setError(message);
    }
    finally { setBusy(false); }
  };

  return (
    <>
      <div className="page-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" />RESEARCH HARNESS</div><h1>Controlled experiments</h1>
          <p>Run scoped fault scenarios against the deterministic sandbox and inspect actual framework outputs.</p></div>
        <span className="environment-tag experiment-tag"><FlaskConical size={14} /> SANDBOX ONLY</span>
      </div>
      <div className="experiments">
      <section className="surface experiment-config">
        <div className="section-heading"><div><span className="section-kicker">SCENARIO CONFIGURATION</span><h2>Run an experiment</h2></div><FlaskConical size={18} className="panel-icon" /></div>
        <label>Scenario
          <select value={scenario} onChange={e => {
            setScenario(e.target.value);
            setResource(SCENARIOS.find(s => s.id === e.target.value)?.targets[0] ?? "web-01");
          }}>
            {SCENARIOS.map(s => <option key={s.id} value={s.id}>{s.id} · {s.label}</option>)}
          </select>
        </label>
        <label>Authorised sandbox target
          <select value={resource} onChange={e => setResource(e.target.value)}>
            {selectedScenario.targets.map(target => <option key={target}>{target}</option>)}
          </select>
        </label>
        <label>Evaluation cycles <input type="number" min={1} max={10} value={cycles}
                                        onChange={e => setCycles(Math.min(10, Math.max(1, Number(e.target.value) || 1)))} /></label>
        <p className="scenario-description"><span>{scenario}</span>{selectedScenario.description}</p>
        <div className="button-row">
          <button className="button button-primary" disabled={busy} onClick={() => void inject()}>{busy ? <><span className="loading-dot" /> Control plane running experiment…</> : <><FlaskConical size={15} /> Run arm C · InfraSentinel</>}</button>
          <button className="button button-quiet" disabled={busy} onClick={() => void reset()}><RotateCw size={15} /> Reset sandbox</button>
        </div>
        <div className="safety-note"><ShieldCheck size={16} /><span><b>Isolated by design</b> — experiment requests are limited to scenario-specific sandbox resources. Reset clears sandbox incidents and findings; the audit trail and completed run records are retained.</span></div>
        <div className="comparison-arms">
          <span className="section-kicker">COMPARISON METHODOLOGY</span>
          <div className="comparison-arm"><i>A</i><span><b>Alarm + manual runbook</b><small>Baseline arm · external procedure; not run by this harness.</small></span><em>NOT EXECUTED</em></div>
          <div className="comparison-arm"><i>B</i><span><b>Ungated native automation</b><small>Baseline arm · AWS automation; not configured in this sandbox.</small></span><em>NOT EXECUTED</em></div>
          <div className="comparison-arm arm-active"><i>C</i><span><b>InfraSentinel policy-controlled</b><small>Scoped sandbox execution · experiment history persisted.</small></span><em>AVAILABLE</em></div>
          <p>Protocol minima: 10 Arm A repetitions and 20 repetitions per automated arm. No significance tests or between-arm claims are produced before the minimum is met.</p>
        </div>
        {error && <p className="error" role="alert"><AlertTriangle size={14} /> {error}</p>}
      </section>
      <section className="surface experiment-log">
        <div className="section-heading"><div><span className="section-kicker">PERSISTED RUN HISTORY</span><h2>Observed outcomes</h2></div><span className="adapter-count">{runs.length} runs</span></div>
        <p className="section-description">Each row reflects a completed Arm C request stored by the control plane. Detection latency starts at fault injection; recovery latency is not inferred.</p>
        {runs.length === 0 ? <div className="section-empty compact-empty"><FlaskConical size={18} /><b>No experiment executions recorded</b><span>Run a sandbox scenario to create the first persistent run record.</span></div>
          : <div className="run-history">
            {runs.map(run => (
              <article className="run-record" key={run.id}>
                <div className="run-record-top">
                  <span className={`run-state ${run.status}`}>{run.status === "detected" ? <CheckCircle2 size={12} /> : <AlertTriangle size={12} />}{run.status.replace(/_/g, " ")}</span>
                  <span className="run-record-id">{run.id}</span>
                  <time>{new Date(run.started_at).toLocaleString()}</time>
                </div>
                <div className="run-record-title"><b>{run.scenario}</b><span>{SCENARIOS.find(item => item.id === run.scenario)?.label ?? run.scenario}</span><code>{run.target}</code></div>
                <div className="run-record-metrics">
                  <span><small>ARM</small><b>C · InfraSentinel</b></span>
                  <span><small>DETECTION</small><b>{run.detection_latency_seconds === null ? "Not detected" : `${run.detection_latency_seconds.toFixed(3)}s`}</b></span>
                  <span><small>RECOVERY</small><b>{run.recovery_latency_seconds === null ? "Not measured" : `${run.recovery_latency_seconds.toFixed(3)}s`}</b></span>
                  <span><small>SIGNALS</small><b>{run.signal_count}</b></span>
                </div>
                <p>{run.result_summary}</p>
              </article>
            ))}
          </div>}
      </section>
      </div>
    </>
  );
}
