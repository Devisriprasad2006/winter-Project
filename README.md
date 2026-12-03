# Secure Code Analyzer

A full-stack Secure Code Analyzer with a React/Vite frontend and FastAPI backend. It supports Java and Python static-analysis workflows, Argon2 password hashing, JWT authentication, private scan history, findings, risk scoring, optional Ollama explanations, and PDF reports.

## Architecture

```mermaid
flowchart LR
  Browser --> React[React 19 frontend]
  React --> API[FastAPI API]
  API --> Auth[JWT and Argon2]
  API --> Scanner[Custom rules / Semgrep / Bandit]
  API --> DB[(SQLite dev / PostgreSQL prod)]
  API --> PDF[ReportLab PDF]
  Scanner -. optional .-> LLM[Ollama]
```

## Prerequisites

- Windows PowerShell
- Python 3.13
- Node.js 24 and npm
- Optional: Semgrep and Bandit for external scanner coverage
- Optional: Ollama for AI explanations

## Local setup

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
npm install
```

Start both processes:

```powershell
.\start-dev.ps1
```

Or start separately:

```powershell
python -m alembic upgrade head
python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
npm run dev
```

- Frontend: `http://127.0.0.1:5173`
- Swagger: `http://127.0.0.1:8000/docs`
- Health: `http://127.0.0.1:8000/health`

## Configuration

Copy `.env.example` to `.env`. Important variables:

- `DATABASE_URL`: SQLite default or PostgreSQL URL in production
- `JWT_SECRET_KEY`: required strong secret; never commit it
- `ACCESS_TOKEN_EXPIRE_MINUTES`
- `FRONTEND_URL`: comma-separated explicit CORS origins
- `MAX_UPLOAD_SIZE`
- `SCAN_TIMEOUT`
- `LLM_PROVIDER`: `none` or `ollama`
- `OLLAMA_BASE_URL`
- `OLLAMA_MODEL`
- `OLLAMA_API_KEY`: server-side Ollama Cloud API key; never put it in `VITE_*` variables
- `OLLAMA_TIMEOUT_SECONDS`
- `VITE_API_BASE_URL`: frontend backend URL

In production, set `APP_ENV=production`, a real PostgreSQL URL, a strong JWT secret, and explicit frontend origins. API documentation is disabled in production.

For PostgreSQL, use a SQLAlchemy URL such as
`postgresql+psycopg://USER:PASSWORD@HOST:5432/DATABASE`; the PostgreSQL driver is included in
`requirements.txt`. Keep credentials in the untracked `.env`, not in source control.

## Database migrations

The Windows `start-dev.ps1` script applies Alembic migrations before starting the API. To manage
migrations manually:

```powershell
python -m alembic upgrade head
python -m alembic current
```

The initial migration creates missing tables and adds AI metadata columns without dropping
existing tables or data. It can register an already initialized SQLite database and preserve its
records.

## Ollama

For local Ollama, install Ollama, start its service, and pull a model:

```powershell
ollama pull qwen2.5-coder:7b
```

Set `LLM_PROVIDER=ollama`, `OLLAMA_BASE_URL=http://127.0.0.1:11434`, and
`OLLAMA_MODEL=qwen2.5-coder:7b` in `.env`. Local inference does not need an API key. For
Ollama Cloud, configure its `/v1` endpoint and put the Cloud key in `OLLAMA_API_KEY`.

## API

- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `GET /api/v1/auth/me`
- `POST /api/v1/scans`
- `GET /api/v1/scans/{id}`
- `GET /api/v1/scans/{id}/status`
- `GET /api/v1/scans/{id}/results`
- `DELETE /api/v1/scans/{id}`
- `GET /api/v1/history`
- `GET /api/v1/vulnerabilities/{id}`
- `PATCH /api/v1/vulnerabilities/{id}`
- `GET /api/v1/dashboard`
- `GET /api/v1/reports/{scan_id}`
- `GET /api/v1/reports/{scan_id}/download`

`GET /api/v1/vulnerabilities` lists findings owned by the authenticated user.

## Frontend integration

The React application loads scans, findings, dashboard metrics, and report previews from FastAPI. Browser storage is limited to theme, interface preferences, and the JWT. Seed scans and generated finding data are not used. Scanner results and AI-generated recommendations are presented separately.

## Risk formula

The estimated risk score is the sum of finding weights: Critical=25, High=15, Medium=8, Low=3, Informational=1, capped at 100. It is an estimated review priority, not a guarantee of security or an exploitable-vulnerability count.

## Security and limitations

- Uploaded code is never executed.
- Scanner workloads use a temporary directory and execution timeout.
- Custom findings are potential findings until confirmed by a scanner or human review.
- Custom rules use source-line patterns rather than whole-program data-flow analysis. They can miss
  vulnerabilities expressed indirectly and can flag safe-looking patterns; review each finding.
- LLM output is not authoritative and cannot invent or change scanner findings.
- Semgrep, Bandit, or Ollama absence is reported rather than silently claiming a clean or explained result.
- Production deployments should run scanners in isolated containers with restricted network/filesystem access.
- Source code is held only during request processing and is not persisted.

## Tests

```powershell
python -m pytest backend\tests -q
npm run lint
npm run build
```

GitHub Actions runs backend tests and database migrations, as well as frontend lint and production
build checks.

## Docker

```powershell
docker compose up --build
```

The Compose database is a local SQLite development volume. Use managed PostgreSQL and secrets for public deployment.
