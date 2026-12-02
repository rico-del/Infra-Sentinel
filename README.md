# InfraSentinel

InfraSentinel is a cloud reliability and security research prototype. It connects a React operations console to a FastAPI control plane for observation, incident correlation, configuration analysis, policy decisions, approval, remediation, verification, and audit.

## Architecture and capability status

- **Frontend:** React, TypeScript, and Vite (`src/`); typed HTTP client in `src/lib/api.ts`.
- **API/control plane:** FastAPI (`backend/app/main.py`) composes the domain service, adapters, detection, correlation, policy, and execution layers.
- **Relational persistence:** SQLAlchemy repositories persist incident and finding snapshots, append-only audit events, experiment runs, sandbox state, kill-switch state, and execution idempotency state. Local development defaults to SQLite at `.data/infrasentinel.db`; PostgreSQL is supported through `DATABASE_URL`. Schema creation uses SQLAlchemy `create_all`; a versioned migration system has not yet been added.
- **Policy:** The local policy engine remains available for development. When `OPA_URL` is configured, remediation decisions are sent to the Rego policy in `backend/policies/remediation.rego`. OPA timeouts, errors, or invalid results fail closed. The configured Compose stack includes OPA; production policy rollout and independent policy review remain required.
- **Prometheus:** A Prometheus adapter queries range data for service availability and CPU when `PROMETHEUS_URL` is configured. The local Compose stack includes Prometheus and node-exporter. Collection currently runs during an explicit experiment/evaluation cycle; there is no continuous scheduler or alert webhook endpoint.
- **AWS and Terraform:** Adapter interfaces and implementations exist, but this control plane does not enable AWS remediation. Fault injection and execution remain restricted to the deterministic sandbox. Do not configure production credentials or connect production infrastructure to this prototype.
- **Identity:** There is no authentication, role enforcement, or tenant isolation. Actor values submitted by the UI are labels, not verified identities.

## Start the local stack

Requirements: Python 3.10+, Node.js 20+, and Docker Compose.

```bash
# Terminal 1: local PostgreSQL, OPA, Prometheus, and node-exporter
docker compose up -d postgres opa prometheus node-exporter

# Terminal 2: API
python3 -m pip install -r backend/requirements-dev.txt
export DATABASE_URL=postgresql+psycopg://infrasentinel:local-dev-only@localhost:5432/infrasentinel
export OPA_URL=http://localhost:8181
export PROMETHEUS_URL=http://localhost:9090
uvicorn app.main:app --app-dir backend --reload --port 8000

# Terminal 3: dashboard
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` and `/health` to port 8000. API health and interactive documentation are available at `http://localhost:8000/health` and `http://localhost:8000/docs`.

For a lightweight offline local run, omit `DATABASE_URL`, `OPA_URL`, and `PROMETHEUS_URL`: the API uses a local SQLite database and the explicit development policy engine. This mode does not imply OPA or Prometheus is active. The API process must run from the repository root for the default `.data/infrasentinel.db` path.

## Configuration

Frontend:

```dotenv
# Empty uses the same-origin Vite proxy.
VITE_API_BASE=
INFRASENTINEL_API_TARGET=http://localhost:8000
```

Backend:

```dotenv
DATABASE_URL=postgresql+psycopg://infrasentinel:local-dev-only@localhost:5432/infrasentinel
OPA_URL=http://localhost:8181
PROMETHEUS_URL=http://localhost:9090
INFRA_SENTINEL_CORS_ORIGINS=http://localhost:5173,http://localhost:4173
```

The backend does not automatically load `.env` files; export environment variables in the process environment. The Compose database password is only for local development. Use secret management and separately reviewed credentials for any deployed environment.

## Research experiments

The harness records actual Arm C sandbox runs, including scenario, target, repetition timestamps, evaluation-cycle count, signals, detections, and measured injection-to-detection latency where a new incident is created. Recovery latency is deliberately `null` because the current fault-injection endpoint does not execute and verify a recovery as part of the same measured experiment.

The comparison protocol distinguishes:

- **Arm A:** threshold alarm followed by manual runbook response (not executed by this harness).
- **Arm B:** ungated native automation (not configured or executed by this harness).
- **Arm C:** InfraSentinel policy-controlled workflow in the isolated sandbox.

Arm A requires at least 10 repetitions and automated arms require at least 20 in the research protocol. Individual run records are retained, but this prototype does not implement repeat randomisation/seeds, Locust load, ground-truth labels, baseline-arm collection, statistical tests, or cross-arm comparisons. The UI will not present uncollected baselines or under-sampled metrics as results.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | API status, environment, policy-engine mode, and Prometheus configuration status |
| `GET` | `/api/overview` | Resource health, current observations, incident/finding distributions, adapters, and recent experiment runs |
| `GET` | `/api/incidents` | Incidents, optionally filtered by `kind` |
| `GET` | `/api/incidents/{id}` | Incident details and response workflow |
| `POST` | `/api/incidents/{id}/approve` | Approve a pending action with an actor label and required comment |
| `POST` | `/api/incidents/{id}/reject` | Reject a pending action with an actor label and required comment |
| `POST` | `/api/incidents/{id}/execute` | Execute an approved, dry-run-passed proposal |
| `GET` | `/api/findings` | Findings, optionally filtered by `category` |
| `GET` | `/api/audit` | Newest-first persisted audit records |
| `GET` | `/api/audit/verify` | Verify the persisted hash chain |
| `POST` | `/api/kill-switch` | Engage or release the execution kill switch |
| `GET` | `/api/policy` | Effective policy checks and policy-engine mode |
| `GET` | `/api/actions` | Action catalogue from configured adapters |
| `POST` | `/api/experiments/run` | Inject an allowlisted scenario fault, run evaluation cycles, and persist the Arm C result |
| `GET` | `/api/experiments/runs` | Persisted experiment records |
| `GET` | `/api/experiments/summary` | Per-scenario/per-arm descriptive metrics; sample thresholds are enforced |
| `POST` | `/api/experiments/fault` | Inject a scenario-specific fault without creating an experiment-run record |
| `POST` | `/api/experiments/cycle` | Evaluate current signals |
| `POST` | `/api/experiments/reset` | Reset sandbox detections and state; retain audit and experiment history |

## Safety and operational boundaries

Scenario-to-resource allowlists are enforced by the backend. The sandbox executor cannot contact AWS or alter external infrastructure. Dry-run, policy evaluation, approval state, kill switch, idempotency, and verification are enforced server-side. The database preserves the kill-switch state across API restarts.

The current policy supports risk-class autonomy (R0/R1 eligible for auto-approval, R2 requires human approval, R3 blocked), allowlisting, environment scope, confidence checks, rate limits, blast-radius checks, and optional freeze windows. Authentication/authorization and separation-of-duties identity checks are not implemented. Do not use the development actor labels as access control.

## Tests and build

```bash
npm run build
PYTHONPATH=backend python3 -m pytest backend/tests
```

## Project layout

- `src/` — operations console, shared design system, and typed API client
- `backend/app/` — API, domain/service, persistence, adapters, policy, analysis, and execution
- `backend/policies/` — OPA Rego policy
- `backend/tests/` — API, persistence, Prometheus normalization, and safety tests
- `monitoring/` — Prometheus scrape configuration
- `compose.yaml` — local PostgreSQL, OPA, and Prometheus dependencies
- `assets/` — research proposal and supporting documentation
