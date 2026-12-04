# API Documentation

Base prefix: `/api/v1` (Swagger UI available at `/docs` in development).

## Health
- `GET /health` and `GET /api/v1/health` — Database readiness check (`200 ok` / `503`).

## Authentication & User Management
- `POST /api/v1/auth/register` — Create account (`name`, `email`, `password` 12+ chars).
- `POST /api/v1/auth/login` — Obtain JWT bearer token.
- `GET /api/v1/auth/me` — Get current user profile.
- `PATCH /api/v1/auth/me` — Update display name.
- `POST /api/v1/auth/change-password` — Update password while authenticated.
- `POST /api/v1/auth/password-reset/request` — Request password reset token.
- `POST /api/v1/auth/password-reset/confirm` — Confirm password reset with token.
- `DELETE /api/v1/auth/me` — Permanently delete account and all owned data (requires password).

## Scanning & Findings
- `POST /api/v1/scans` — Start Java, Python, or dependency manifest (`requirements.txt`, `pyproject.toml`, `pom.xml`, `build.gradle`) scan.
- `POST /api/v1/scans/github` — Scan an authorized GitHub repository (`repo_url`, `branch`, `language`, `authorization_confirmed`).
- `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `GET /api/v1/scans/{id}/status`, `GET /api/v1/scans/{id}/results`, `DELETE /api/v1/scans/{id}`.
- `GET /api/v1/history` — List user's scan history.
- `GET /api/v1/vulnerabilities`, `GET /api/v1/vulnerabilities/{id}`, `PATCH /api/v1/vulnerabilities/{id}`.

## Dashboard, Reports & AI
- `GET /api/v1/dashboard` — User-scoped scan counts (`total_scans`, `completed_scans`, `failed_scans`), severity counts, trends.
- `GET /api/v1/reports/{scan_id}` — JSON report preview.
- `GET /api/v1/reports/{scan_id}/download` — Download PDF security report.
- `GET /api/v1/ai/status` — Configured LLM provider status.
- `POST /api/v1/ai/analyze` — Direct LLM code vulnerability analysis.
- `POST /api/v1/ai/findings/{finding_id}/explain` — Generate & persist AI explanation/remediation.
- `POST /api/v1/ai/scans/{scan_id}/review` — AI-assisted code review.
- `POST /api/v1/ai/scans/{scan_id}/summary` — AI-generated scan summary.
