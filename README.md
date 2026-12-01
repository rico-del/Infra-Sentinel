# InfraSentinel

Policy-controlled observability, security analysis, and incident remediation for cloud infrastructure.

This first vertical slice includes a FastAPI control-plane API and React dashboard. It uses a deterministic demo environment so the complete incident-to-approval flow can be explored without cloud credentials.

## Run locally

```bash
# API (Python 3.10+)
python3 -m pip install -r backend/requirements.txt
uvicorn app.main:app --app-dir backend --reload --port 8000

# Dashboard (Node 20+)
npm install
npm run dev
```

Open `http://localhost:5173`. API documentation is at `http://localhost:8000/docs`.

## Safety model in this slice

- R0 observations are allowed, R1 actions can be automatically approved, R2 actions need an approver, and R3 actions are blocked.
- The kill switch prevents action execution.
- All workflow decisions are appended to a hash-chained audit trail.
- The demo executor never connects to AWS or changes infrastructure.

## Project layout

- `backend/app/` — FastAPI API, domain models, policy and demo repository
- `src/` — React/TypeScript operations dashboard
- `assets/` — original project proposal and documentation
