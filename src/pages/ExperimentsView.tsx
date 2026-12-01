import { useState } from "react";
import { api } from "../lib/api";

// Experiment harness for the Table 3 fault-injection scenarios.
const SCENARIOS = [
  { id: "E1", label: "E1 CPU overload", target: "web-01" },
  { id: "E2", label: "E2 Service failure", target: "api-01" },
  { id: "E3", label: "E3 Terraform drift", target: "web-asg" },
  { id: "E4", label: "E4 Insecure configuration", target: "sg-web-public" },
  { id: "E5", label: "E5 Failed deployment", target: "web-01" },
  { id: "E6", label: "E6 Automated remediation", target: "api-01" },
];

export default function ExperimentsView({ onChanged }: { onChanged: () => void }) {
  const [scenario, setScenario] = useState("E1");
  const [resource, setResource] = useState("web-01");
  const [cycles, setCycles] = useState(1);
  const [log, setLog] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  const add = (line: string) => setLog(prev => [`${new Date().toLocaleTimeString()} ${line}`, ...prev].slice(0, 50));

  const inject = async () => {
    setBusy(true);
    try {
      const result = await api.injectFault(scenario, resource);
      add(`injected ${scenario} on ${resource}: ${result.change_event}`);
      for (let n = 0; n < cycles; n++) {
        const cycle = await api.runCycle();
        add(`cycle ${n + 1}: ${cycle.opened.length ? `opened ${cycle.opened.join(", ")}` : "no new incidents"} (${cycle.signal_count} signals)`);
      }
      onChanged();
    } catch (e) { add(`error: ${e instanceof Error ? e.message : String(e)}`); }
    finally { setBusy(false); }
  };

  const reset = async () => {
    setBusy(true);
    try { await api.reset(); await api.runCycle(); await api.runCycle(); await api.runCycle();
      add("environment reset to declared state"); onChanged();
    } catch (e) { add(`error: ${e instanceof Error ? e.message : String(e)}`); }
    finally { setBusy(false); }
  };

  return (
    <div className="experiments">
      <section className="panel">
        <h4>Run configuration</h4>
        <label>Scenario
          <select value={scenario} onChange={e => {
            setScenario(e.target.value);
            setResource(SCENARIOS.find(s => s.id === e.target.value)?.target ?? "web-01");
          }}>
            {SCENARIOS.map(s => <option key={s.id} value={s.id}>{s.label}</option>)}
          </select>
        </label>
        <label>Resource <input value={resource} onChange={e => setResource(e.target.value)} /></label>
        <label>Evaluation cycles <input type="number" min={1} max={10} value={cycles}
                                        onChange={e => setCycles(Math.max(1, Number(e.target.value)))} /></label>
        <div className="buttons">
          <button disabled={busy} onClick={inject}>{busy ? "Running…" : "Inject fault and run cycles"}</button>
          <button className="danger" disabled={busy} onClick={reset}>Reset environment</button>
        </div>
        <p className="hint">Detection needs 3 sustained evaluation windows for CPU faults; drift and security findings
          open in a single cycle. R1 actions auto-approve, R2 wait for an approver, R3 are blocked.</p>
      </section>
      <section className="panel">
        <h4>Run log</h4>
        <ul className="runlog">{log.map((l, i) => <li key={i}>{l}</li>)}</ul>
      </section>
    </div>
  );
}
