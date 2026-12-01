# NetSentry

NetSentry is a network intrusion detection project. The existing detector uses Scapy packet capture, hand-built NSL-KDD feature mapping, a binary scikit-learn model, and a packet-count heuristic. The dashboard originally read local CSV files through Streamlit. This branch adds a FastAPI/PostgreSQL alert service and a React dashboard for investigation, recorded model evidence, and analytics.

## Current architecture

```text
Scapy monitor (src/monitor.py)
  ├─ model prediction + sliding-window packet heuristic
  ├─ local CSV event log (kept for Streamlit compatibility)
  └─ optional HTTP alert ingestion
       └─ FastAPI (backend/app)
            └─ PostgreSQL (alerts, notes, activity history)
            └─ Redis pub/sub → authenticated WebSocket → React dashboard
```

The dataset and trained model are not stored in this repository. The monitor loads `models/best_model.pkl`; `src/evaluation.py` expects `dataset/KDDTrain+.txt`. The feature mapping and training pipeline use NSL-KDD, not CIC-IDS2017. The evaluation script creates the model artifact and metrics. Do not treat tracked evaluation metrics as a fresh model evaluation.

The `block` action in `src/prevention.py` currently writes an IP to a local blacklist file; it does not configure a host or network firewall. Model confidence and attack probability are stored separately. Evidence includes the model threshold, hashed model version, input feature values, and whether the packet-count heuristic fired. It does not yet calculate local SHAP feature attributions.

## Run the API and dashboard

Requires Docker Compose.

```bash
cp .env.example .env
# Set unique local secrets in .env before starting.
docker compose up --build
```

Open the dashboard at <http://localhost:5173> and API docs at <http://localhost:8000/docs>. PostgreSQL migrations and initial analyst-account setup run when the API container starts. Analyst endpoints use short-lived JWT bearer tokens; detector ingestion uses the separate shared `X-API-Key`. Set all secrets in `.env` to private values. This is a project demo and still needs production hardening before public deployment.

For a local Python API without Docker:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
export DATABASE_URL=sqlite:///./netsentry.db
export NETSENTRY_ADMIN_PASSWORD='choose-a-strong-local-password'
alembic upgrade head
python -m app.bootstrap
uvicorn app.main:app --reload
```

For local live updates, start Redis separately and set `REDIS_URL=redis://localhost:6379/0` before starting the API. If Redis is not configured, the alert and analytics APIs remain available and the dashboard can be refreshed manually; `/ws/alerts` closes with code `1013`.

## Connect the detector

First install the root Python dependencies and provide the dataset/model artifacts described above. Start the API, then in another terminal run:

```bash
export NETSENTRY_API_URL=http://localhost:8000
export NETSENTRY_API_KEY=local-development-key
python src/monitor.py
```

Packet capture may require elevated privileges and an explicit network interface on your system. The current monitor uses Scapy's default interface. API submissions use a bounded in-memory background queue so network latency does not pause packet processing. If delivery fails or the queue fills, the event remains in the CSV and a warning is printed; submissions are not durably queued or retried and can be lost when the process exits.

## Implemented API

Analyst routes require a bearer token returned by `POST /api/v1/auth/login`. Detector ingestion requires `X-API-Key`.

| Method | Route | Purpose |
|---|---|---|
| `POST` | `/api/v1/auth/login` | Exchange analyst username/password for a short-lived JWT |
| `WS` | `/ws/alerts` | Authenticate with `{"access_token":"…"}` as the first WebSocket message, then receive committed alert, status, and note events |
| `POST` | `/api/v1/ingest/alerts` | Persist a detector alert and create its initial history event |
| `GET` | `/api/v1/alerts` | Filter alerts by status, severity, attack type, source IP, time, and pagination |
| `GET` | `/api/v1/alerts/{id}` | Read one alert |
| `PATCH` | `/api/v1/alerts/{id}/status` | Change investigation status with transition validation and history |
| `POST` | `/api/v1/alerts/{id}/notes` | Add an analyst note |
| `GET` | `/api/v1/alerts/{id}/activity` | Read status events and notes |
| `GET` | `/api/v1/alerts/{id}/explanation` | Read recorded model and heuristic evidence |
| `GET` | `/api/v1/analytics/summary` | Counts by severity/status and average attack probability |
| `GET` | `/api/v1/analytics/timeseries` | Alert counts grouped by minute, hour, or day |
| `GET` | `/api/v1/analytics/breakdown` | Counts by severity, attack type, or status |
| `GET` | `/api/v1/analytics/top-sources` | Most frequent source IPs |
| `GET` | `/api/v1/analytics/model-performance` | Read tracked evaluation metrics, if present |

The status lifecycle is `open`, `investigating`, `resolved`, or `false_positive`. Severity (`warning`, `alert`, `block`) is independent of investigation status and recorded response action.

## Tests

```bash
python -m pip install -r backend/requirements.txt
PYTHONPATH=backend python -m pytest backend/tests
cd frontend
npm install
npm test
npm run build
```

Backend API tests use an in-memory SQLite database. Production/local Compose uses PostgreSQL. Frontend tests cover the investigation evidence and dashboard navigation. GitHub Actions runs the backend and frontend checks on pushes and pull requests.

## Existing detector modules

- `src/feature_engineer.py` maps Scapy packets into NSL-KDD feature columns.
- `src/preprocessing.py` encodes the training data and shapes inference rows.
- `src/traffic_analyzer.py` implements packet counts and warning/alert/block thresholds.
- `src/evaluation.py` trains and evaluates the model and writes global feature importance.
- `src/logger.py` keeps the legacy CSV and optionally posts structured alert evidence.
- `src/dashboard.py` remains the original Streamlit dashboard; the new React app is under `frontend/`.
