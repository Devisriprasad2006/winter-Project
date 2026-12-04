# Secure Code Analyzer

A full-stack Secure Code Analyzer with a React/Vite frontend and FastAPI backend. It supports Java and Python static-analysis workflows, Argon2 password hashing, JWT authentication, private scan history, findings, risk scoring, optional Google Gemini (Google AI Studio) or Ollama AI analysis, and PDF reports.

## Architecture

```mermaid
flowchart LR
  Browser --> React[React 19 frontend]
  React --> API[FastAPI API]
  API --> Auth[JWT and Argon2]
  API --> Scanner[Custom rules / Semgrep / Bandit]
  API --> DB[(SQLite dev / PostgreSQL prod)]
  API --> PDF[ReportLab PDF]
  Scanner -. optional .-> LLM[Google Gemini / Ollama]
```

## Prerequisites

- Windows PowerShell
- Python 3.13
- Node.js 24 and npm
- Optional: Semgrep and Bandit for external scanner coverage
- Optional: Google AI Studio API key (`GEMINI_API_KEY`) or Ollama for AI analysis

## Local setup

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
npm ci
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

Both health endpoints verify database connectivity and return HTTP 503 when the database is
unavailable; they are readiness checks rather than process-only liveness checks.

## Configuration

Copy `.env.example` to `.env`. Important variables:

- `DATABASE_URL`: SQLite default or PostgreSQL URL in production
- `JWT_SECRET_KEY`: required strong secret; never commit it
- `ACCESS_TOKEN_EXPIRE_MINUTES`
- `FRONTEND_URL`: comma-separated explicit CORS origins
- `MAX_UPLOAD_SIZE`
- `SCAN_TIMEOUT`
- `LLM_PROVIDER`: `none`, `gemini`, or `ollama`
- `LLM_MODEL`: optional unified model override
- `GEMINI_API_KEY`: server-side Google AI Studio API key; never put it in `VITE_*` variables
- `GEMINI_MODEL`: default `gemini-3.5-flash-lite`
- `GEMINI_TIMEOUT_SECONDS`: request timeout in seconds (default `30`)
- `OLLAMA_BASE_URL`
- `OLLAMA_MODEL`
- `OLLAMA_API_KEY`: server-side Ollama Cloud API key; never put it in `VITE_*` variables
- `OLLAMA_TIMEOUT_SECONDS`
- `VITE_API_BASE_URL`: frontend backend URL
- `MAX_UPLOAD_SIZE`: maximum combined source bytes accepted per scan (default 10 MiB)

In production, set `APP_ENV=production`, a real PostgreSQL URL, a strong JWT secret, and explicit frontend origins. API documentation is disabled in production.
Production startup rejects the development JWT secret and SQLite database configuration.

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
records. The baseline migration intentionally refuses automatic downgrade because it cannot know
which tables predated Alembic; restore a verified backup or add a forward migration instead.

## Google Gemini (Google AI Studio)

Google Gemini is supported as a backend LLM provider via the Google AI Studio `generateContent` API (`x-goog-api-key` header authentication).

### AI capabilities

When `LLM_PROVIDER=gemini` is configured with a valid `GEMINI_API_KEY`, SecureCodeLM provides:

- **Vulnerability analysis**: Analyzes redacted source code alongside static scanner findings (during scans and via `POST /api/v1/ai/analyze` or `POST /api/v1/ai/scans/{id}/review`) to surface additional candidate security weaknesses (`scanner_source="llm"`, `status="potential"`) without overriding deterministic scanner findings.
- **Finding explanations**: Explains what each vulnerability is, root cause, defensive-level impact, and why the severity applies (`POST /api/v1/ai/findings/{id}/explain`).
- **Remediation suggestions**: Generates context-aware `secure_recommendation` guidance and `corrected_code` examples for detected findings.
- **Scan summaries**: Produces scan-level executive summaries, critical/high-risk highlights, common patterns, and remediation priorities (`POST /api/v1/ai/scans/{id}/summary`).

### Local `.env` configuration

Copy `.env.example` to `.env` (gitignored) and set:

```env
LLM_PROVIDER=gemini
GEMINI_API_KEY=your-google-ai-studio-api-key
GEMINI_MODEL=gemini-3.5-flash-lite
GEMINI_TIMEOUT_SECONDS=30
```

Core static scanning, findings, risk scores, dashboards, and PDF reports continue to work when `LLM_PROVIDER=none` or when Gemini is unavailable; AI-dependent endpoints return HTTP `503` and scans fall back cleanly to deterministic recommendations.

**Security note**: Keep `GEMINI_API_KEY` strictly on the backend (in `.env` locally or in Render's secret environment variables). Never place API keys in frontend source files or any `VITE_*` variable, as Vite embeds `VITE_*` values into client-side browser bundles.

## Ollama

For local Ollama, install Ollama, start its service, and pull a model:

```powershell
ollama pull qwen2.5-coder:7b
```

Set `LLM_PROVIDER=ollama`, `OLLAMA_BASE_URL=http://127.0.0.1:11434`, and
`OLLAMA_MODEL=qwen2.5-coder:7b` in `.env`. Local inference does not need an API key. For
Ollama Cloud, configure `OLLAMA_BASE_URL=https://ollama.com/v1`, select the Cloud model, and
put the key in `OLLAMA_API_KEY`. The key stays on the backend. The AI status endpoint reports
configuration, not live model availability; actual requests can still fail if the service, model,
or credentials are unavailable. Core scanning, findings, risk scores, dashboards, and PDF reports
work with `LLM_PROVIDER=none`; AI explanations, reviews, and summaries need a responding provider.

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
- `GET /api/v1/ai/status`
- `POST /api/v1/ai/analyze`
- `POST /api/v1/ai/findings/{id}/explain`
- `POST /api/v1/ai/scans/{id}/review`
- `POST /api/v1/ai/scans/{id}/summary`

`GET /api/v1/vulnerabilities` lists findings owned by the authenticated user.

## Frontend integration

The React application loads scans, findings, dashboard metrics, and report previews from FastAPI. Browser storage is limited to theme, interface preferences, and the JWT. Seed scans and generated finding data are not used. Scanner results and AI-generated recommendations are presented separately.

## Risk formula

The estimated risk score is the sum of finding weights: Critical=25, High=15, Medium=8, Low=3, Informational=1, capped at 100. It is an estimated review priority, not a guarantee of security or an exploitable-vulnerability count.

## Security and limitations

- Uploaded code is never executed.
- Scanner workloads use temporary directories that are cleaned up and per-tool execution timeouts.
- Authentication is limited to 10 login attempts per minute and 5 registrations per minute per
  client address. Scanning is limited to 10 requests per minute. The default limiter is in-memory
  and is intended for a single backend instance; configure shared rate-limit storage before scaling
  horizontally.
- Full uploaded files are not retained, but finding snippets and scanner-derived metadata are saved
  with each private scan in the configured database. Do not upload source you are not authorized
  to share with this service.
- Custom findings are potential findings until confirmed by a scanner or human review.
- Custom rules use source-line patterns rather than whole-program data-flow analysis. They can miss
  vulnerabilities expressed indirectly and can flag safe-looking patterns; review each finding.
- LLM output is not authoritative and cannot invent or change scanner findings.
- Semgrep, Bandit, Gemini, or Ollama absence is reported rather than silently claiming a clean or explained result.
- Production deployments should run scanners in isolated containers with restricted network/filesystem access.
- Missing external scanners make the scan explicitly partial; custom rules are not a substitute for
  Semgrep or Bandit.

## Tests

```powershell
python -m pip check
python -m pytest backend\tests -q
npm run lint
npm run build
npx playwright install chromium
npm run e2e
```

The browser suite starts both services, uses an isolated temporary SQLite database, and removes it
after the run. Playwright needs Chromium installed once. GitHub Actions runs dependency checks,
Alembic migration checks, backend tests against PostgreSQL, frontend lint/build, and browser E2E
workflows.

## Docker

```powershell
docker compose up --build
```

The Compose setup uses a persistent local SQLite volume. Use managed PostgreSQL and secrets for
public deployment.

## Render backend deployment

The root `render.yaml` defines a Python 3.13 web service and a managed PostgreSQL database.
Review the selected Render plans and pricing before deploying; the database plan may incur charges.

1. Connect this GitHub repository in Render and create a Blueprint from `render.yaml`.
2. The Blueprint installs `requirements.txt`, creates a PostgreSQL database, and generates
   `JWT_SECRET_KEY`; it does not put credentials in the repository.
3. Before deployment, set `FRONTEND_URL` to the exact Vercel origin, for example
   `https://your-project.vercel.app` (no path or trailing slash).
4. The Render pre-deploy command runs `python -m alembic upgrade head` once for the deployment.
   The web process starts with `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`.
5. After deployment, open `https://<your-render-service>.onrender.com/health` and verify the
   response is HTTP 200.
6. `render.yaml` configures `LLM_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.5-flash-lite`, and
   `GEMINI_TIMEOUT_SECONDS=30`, with `GEMINI_API_KEY` marked `sync: false`. Set `GEMINI_API_KEY`
   in the Render dashboard environment variables for your web service (or switch `LLM_PROVIDER` to
   `none` / `ollama` as needed; for Ollama Cloud, set `OLLAMA_BASE_URL=https://ollama.com/v1`,
   `OLLAMA_MODEL`, and `OLLAMA_API_KEY`).

Do not use SQLite for production data. Migrations are deployment-managed rather than run from every
web worker startup, avoiding concurrent schema changes when instances restart.

## Vercel frontend deployment

1. Import the same GitHub repository into Vercel and use the repository root as the project root.
2. Use `npm ci` for install, `npm run build` for build, and `dist` as the output directory.
   The checked-in `vercel.json` sends client-side routes to `index.html` for refresh/navigation.
3. Set the Vercel production environment variable `VITE_API_BASE_URL` to the Render service origin,
   for example `https://your-service.onrender.com` (no `/api/v1` suffix).
4. Deploy the frontend, then copy its exact production origin into Render's `FRONTEND_URL` and
   redeploy the backend if needed.

The production frontend refuses to start without `VITE_API_BASE_URL`; the local loopback default
is used only in Vite development mode. Never put database credentials, JWT secrets, `GEMINI_API_KEY`, or `OLLAMA_API_KEY`
in any `VITE_*` variable or frontend code.

## Deployment checklist

- CI and local checks must pass before deployment; confirm GitHub Actions on the deployed commit.
- Configure Render's PostgreSQL and generated JWT secret, then set the exact Vercel CORS origin.
- Set Vercel's backend URL and verify registration, login, a source scan, scan history, report
  preview, and PDF download against the deployed services.
- Live PostgreSQL and Render/Vercel behavior cannot be validated until those accounts/services are
  authorized and deployed. Live Gemini or Ollama Cloud verification requires a privately configured
  API key; no key is needed for ordinary CI or local tests.
