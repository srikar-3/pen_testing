# Security Assessment Console

An authorized security assessment dashboard for public-facing college demonstrations. It provides passive website header checks and static source-code pattern analysis, with private network scanning intentionally disabled in public demo mode.

## Features

- Website assessment: HTTPS, redirects, HSTS, CSP, cookie attributes and mixed-content indicators
- Source analysis: configurable static pattern matches for secrets and unsafe code patterns
- Account registration and sign-in with CSRF protection
- Password hashing, session security and per-IP rate limiting
- SQLite locally or PostgreSQL through `DATABASE_URL`
- HTML/PDF network reports for private deployments
- Health endpoint: `/health`
- Responsive, accessible assessment dashboard

## Local setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## Render deployment

Render settings:

- Runtime: Python 3
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`
- Health check path: `/health`

Required environment variables:

- `SECRET_KEY`: a strong random value
- `DEMO_MODE=true`: disables private network scanning

Recommended optional variables:

- `ADMIN_USERNAME` and `ADMIN_PASSWORD`: demo administrator login
- `DATABASE_URL`: managed PostgreSQL connection
- `RATELIMIT_STORAGE_URI`: Redis-compatible rate-limit storage

Never commit `.env`, database files or generated reports.

## Safety and limitations

Only assess systems and code you own or are explicitly authorized to assess. Public website mode refuses localhost, private, loopback and reserved destinations and follows redirects safely. Static findings are indicators, not confirmed vulnerabilities. This application does not exploit systems or replace a professional penetration test.
