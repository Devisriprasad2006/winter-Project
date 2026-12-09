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

Start both processes (the servers listen on all network interfaces):

```powershell
.\start-dev.ps1
```

Or start separately:

```powershell
python -m alembic upgrade head
python -m uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000
npm run dev -- --host 0.0.0.0
```

- Frontend: `http://127.0.0.1:5173` or the LAN URL printed by the script
- Swagger: `http://127.0.0.1:8000/docs` or the LAN URL printed by the script
- Health: `http://127.0.0.1:8000/health`

To open the app from another device on the same LAN, use the `On your LAN` URL printed by
`start-dev.ps1`. Both devices must be on a network that permits device-to-device connections.
If Windows Firewall prompts you, allow the development servers on your private network only.
The frontend proxies API requests to the backend, so the browser does not need a hard-coded
backend IP address.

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

Migrations create missing tables and add report/AI metadata columns without dropping existing
tables or data. They can register an already initialized SQLite database and preserve its records.
The baseline migration intentionally refuses automatic downgrade because it cannot know which
tables predated Alembic; restore a verified backup or add a forward migration instead.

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

Core static scanning, findings, risk scores, dashboards, and PDF reports continue to work when `LLM_PROVIDER=none` or when Gemini is unavailable; AI-dependent endpoints return HTTP `503` and scans retain deterministic, vulnerability-specific report analysis.

Finding analysis is requested with the language, rule, severity, file, line, scanner observation,
and redacted surrounding source. Structured responses are validated before persistence. Reports
distinguish potential findings from confirmed scanner results and include root cause, conditional
attack scenarios, exploitation conditions, remediation steps, code examples, and verified references.
Rule-specific fallback guidance remains available when AI is disabled or fails; generated code
examples should still be reviewed against the full application and its dependencies.

PDF reports use vector charts, severity-prioritized findings, repeating page furniture, wrapped code
blocks, and pagination-aware continuation markers. The report preview and PDF download remain
authenticated and scoped to the requesting user's scan.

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

## Render Free + Neon Free PostgreSQL deployment

The root `render.yaml` defines a **Render Free** Python 3.13 web service designed to pair with a **Neon Free PostgreSQL** database.

1. Create a free PostgreSQL database on **Neon** (`https://neon.tech`) and copy its pooled/direct connection string:
   ```text
   postgresql://USER:PASSWORD@ep-example.region.aws.neon.tech/neondb?sslmode=require
   ```
   The backend automatically normalizes `postgresql://` to `postgresql+psycopg://` with `pool_pre_ping=True` and `pool_recycle=300`. Never commit `DATABASE_URL` or database credentials to GitHub.
2. Connect this GitHub repository in **Render** as a Blueprint using `render.yaml` (or create a Web Service with `plan: free`). Disable Render's auto-deploy if you want deployments gated by GitHub Actions (`RENDER_DEPLOY_HOOK_URL`).
3. Set the required Render environment variables (`sync: false` in `render.yaml`):
   - `DATABASE_URL`: your Neon PostgreSQL connection string (`?sslmode=require`).
   - `FRONTEND_URL`: your exact Vercel origin, e.g. `https://your-project.vercel.app` (no path or trailing slash).
   - `GEMINI_API_KEY`: your Google AI Studio API key (server-side only).
   - `JWT_SECRET_KEY`: auto-generated by `render.yaml` (`generateValue: true`), or set a 32+ character secret.
4. `render.yaml` runs `python -m alembic upgrade head && uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT` on startup (because Render Free does not support `preDeployCommand`).
5. After deployment, open `https://<your-render-service>.onrender.com/health` and verify HTTP `200`.

### Render Free limitations (512 MB RAM & cold starts)

- **Cold starts**: Render Free instances spin down after 15 minutes of inactivity and take ~35–55 seconds to wake on the first request. The frontend Axios client uses a 65-second timeout to tolerate cold starts.
- **Semgrep memory limit**: Render Free provides 512 MB RAM. Running `semgrep --config auto` downloads remote rules and can exceed 512 MB RAM or time out on free instances. If Semgrep fails or times out, `scanner_manager.py` preserves `custom` and `bandit` findings and marks the scan `partially_completed`. Alternatives if full Semgrep coverage is needed in production: bundle a small local Semgrep ruleset instead of `--config auto`, run scanners in an external worker/container, or upgrade the backend instance RAM.

## CI/CD and GitHub Actions approval

- Pull requests and pushes to `main` run `backend` (PostgreSQL 16 + Alembic + `pytest`), `frontend` (`oxlint` + `vite build`), and `browser-e2e` (Playwright Chromium).
- On `push` to `main`, `deploy-backend` runs only after all 3 check jobs pass and targets the GitHub `production` environment.
- To enable **manual production deployment approval**, go to GitHub **Settings → Environments → `production`**, enable **Required reviewers**, and add `RENDER_DEPLOY_HOOK_URL` to the environment secrets.
- For Vercel, use **Vercel Git integration** (connected to `main`) and disable duplicate GitHub Action deploy steps for the frontend so Vercel builds once per push/merge.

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
