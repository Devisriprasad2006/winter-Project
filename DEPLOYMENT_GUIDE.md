# Deployment Guide (Free-Tier Architecture)

## Stack
- **Frontend**: Vercel Free (`vercel.json`, Vite + React + TypeScript)
- **Backend**: Render Free Web Service (`render.yaml`, Python 3.13 + FastAPI + Uvicorn)
- **Database**: Neon Free PostgreSQL (`DATABASE_URL` with `?sslmode=require`)
- **AI**: Google AI Studio Gemini API (`GEMINI_API_KEY`, `gemini-3.5-flash-lite`)
- **CI/CD**: GitHub Actions (`.github/workflows/ci.yml`)

## Step 1: Neon Free PostgreSQL
1. Create a free project at `https://neon.tech`.
2. Copy the connection string: `postgresql://USER:PASSWORD@HOST/DATABASE?sslmode=require`.

## Step 2: Render Free Backend
1. Connect the GitHub repository in Render using `render.yaml` (`plan: free`).
2. Set environment variables in Render:
   - `DATABASE_URL`: Neon PostgreSQL URL
   - `GEMINI_API_KEY`: Google AI Studio API key
   - `FRONTEND_URL`: Exact Vercel origin (e.g., `https://your-app.vercel.app`)
3. `startCommand` runs `python -m alembic upgrade head && uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`.
4. Verify `GET /health` returns HTTP `200`.

## Step 3: Vercel Free Frontend
1. Import the GitHub repository in Vercel (root directory, `npm ci`, `npm run build`, output `dist`).
2. Set `VITE_API_BASE_URL` to your Render service URL (no `/api/v1` suffix).

## Step 4: GitHub Actions Production Approval
1. In GitHub **Settings → Environments**, create `production` and enable **Required reviewers**.
2. Add `RENDER_DEPLOY_HOOK_URL` as a `production` environment secret.

## Free-Tier Limitations
- **Render Free**: 512 MB RAM (Semgrep `--config auto` may OOM/timeout; `custom` + `bandit` + `dependency` + `secret-scanner` continue to function) and ~35–55s cold starts after 15 minutes of inactivity.
- **Neon Free**: Compute suspends after 5 minutes of inactivity (`pool_pre_ping=True` and `pool_recycle=300` handle reconnection).
