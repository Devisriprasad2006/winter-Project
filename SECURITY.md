# Security Policy & Architecture

## Authentication & Authorization
- Passwords are hashed using **Argon2** (`passlib[argon2]`, `argon2-cffi`).
- Sessions use **HS256 JWT** tokens with configurable expiration (`ACCESS_TOKEN_EXPIRE_MINUTES`).
- Password reset tokens are generated with `secrets.token_urlsafe(32)`, stored as **SHA-256** hashes with a 30-minute TTL, and invalidated after single use.
- All scans, findings, dashboard metrics, history, and PDF reports enforce strict per-user ownership (`user_id == current_user.id`).

## Source Code & Scanner Isolation
- Uploaded source code is **never executed**.
- Static scanners (`bandit`, `semgrep`) run in isolated temporary directories (`tempfile.TemporaryDirectory`) with per-tool timeouts (`SCAN_TIMEOUT`).
- GitHub repository scans validate `https://github.com/<owner>/<repo>` URLs strictly (preventing SSRF), require explicit user authorization (`authorization_confirmed: true`), and fetch source/manifest blobs via GitHub REST API without cloning or running repository hooks.
- Full uploaded files are not retained after scanning; only finding snippets and metadata are stored.

## AI Safeguards
- `GEMINI_API_KEY` and `OLLAMA_API_KEY` are strictly server-side; never placed in `VITE_*` variables or frontend code.
- Source code is redacted (`redact_source`) before LLM calls and wrapped in `<SOURCE_CONTEXT>` untrusted-data delimiters.
- AI responses are schema-validated (`response_validator.py`) and cannot override deterministic scanner severities or findings.

## Rate Limiting & Input Validation
- `slowapi` rate limits: `/auth/register` (`5/min`), `/auth/login` (`10/min`), `/auth/change-password` (`5/min`), `/auth/password-reset/*` (`5/min`), `/scans` (`10/min`), `/scans/github` (`5/min`), `/ai/*` (`20/min`).
- Upload limits: max 20 files per scan, `MAX_UPLOAD_SIZE` (default 10 MiB), UTF-8 validation, and filename sanitization.
