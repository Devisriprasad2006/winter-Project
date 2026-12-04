# Changelog

## 2026-12-04 — Public Multi-User Platform & Deployment Readiness
- **Phase 1 (User Management & Legal)**: Added password reset (`password_reset_tokens` migration `20261204_02`), authenticated password change, account deletion (`DELETE /api/v1/auth/me`), `/privacy`, `/terms`, and scan consent notice.
- **Phase 2 (Advanced Scanning)**: Added expanded secret detection (Google, AWS, GitHub PAT, private keys, DB URLs, JWTs, live tokens), Python/Java dependency vulnerability scanning (`requirements.txt`, `pyproject.toml`, `pom.xml`, `build.gradle`), and authorized GitHub repository scanning (`POST /api/v1/scans/github`).
- **Phase 3–5 (AI, Dashboard & PDF)**: Added transient HTTP 429 retry in `GeminiProvider`, fixed N+1 query in `dashboard_routes.py`, added `failed_scans` metric, and enriched PDF reports with AI explanations and impact.
- **Deployment & Landing Page**: Added public landing page (`src/landing/*`), Google Gemini integration, and Render Free + Neon Free PostgreSQL + Vercel Free + gated GitHub Actions CI/CD configuration.
