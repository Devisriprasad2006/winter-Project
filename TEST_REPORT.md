# Test Report

**Date**: 2026-12-04  
**Environment**: Windows 11, Python 3.13.1, Node.js 24, SQLite (local), Chromium (Playwright)

## Summary
- **Backend (`pytest backend/tests -v`)**: **81 passed, 0 skipped** (auth, multi-user isolation, password reset, account deletion, Java/Python scanning, secret detection, dependency scanning, GitHub repo scanning, Gemini unit + live Google AI Studio inference, Ollama provider, Alembic migrations `20261204_02`, PDF reports, rate limiting).
- **Frontend Lint (`npm run lint`)**: **0 warnings, 0 errors** (`oxlint` across 19 files).
- **Frontend Build (`npm run build`)**: **Passed** (`tsc -b && vite build`).
- **Browser E2E (`npm run e2e`)**: **4 passed** (`auth-profile.spec.ts`, `landing.spec.ts`, `reports.spec.ts`, `scan-workflow.spec.ts`).
