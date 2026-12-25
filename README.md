<div align="center">

# 🛡️ CloudShield

**Production-Hardened, Multi-Tenant Zero-Trust Secure Access Gateway & Developer Portal**

[![CI](https://github.com/Aniket-8314/CloudShield/actions/workflows/ci.yml/badge.svg)](https://github.com/Aniket-8314/CloudShield/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-0ea5e9?logo=render&logoColor=white)](https://cloudshield-gateway-dho9.onrender.com)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.142-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](Dockerfile)
[![Security Audit](https://img.shields.io/badge/pip--audit-0%20CVEs-22c55e)](#security-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[**Live App & Docs →**](https://cloudshield-gateway-dho9.onrender.com) · [**Developer Dashboard →**](https://cloudshield-gateway-dho9.onrender.com/dashboard) · [**Swagger API →**](https://cloudshield-gateway-dho9.onrender.com/docs) · [**Health Check →**](https://cloudshield-gateway-dho9.onrender.com/health)

</div>

---

## Live Deployment

| Resource | URL |
|---|---|
| **Home & Interactive Docs** | https://cloudshield-gateway-dho9.onrender.com |
| **Developer Dashboard (Portal)** | https://cloudshield-gateway-dho9.onrender.com/dashboard |
| **Setup Guide** | https://cloudshield-gateway-dho9.onrender.com/guide |
| **OpenAPI / Swagger UI** | https://cloudshield-gateway-dho9.onrender.com/docs |
| **Health Endpoint** | https://cloudshield-gateway-dho9.onrender.com/health |

> **Recruiter / Reviewer Quick Try:** Open the [Developer Dashboard](https://cloudshield-gateway-dho9.onrender.com/dashboard), create a workspace in under 2 minutes, explore the dark/light sidebar UI, run the one-click **Security Posture Check**, and test the **offline TOTP 2FA** setup (`@username → Set Up 2FA`).

---

## Why CloudShield?

Most full-stack apps deploy a frontend (Vercel / Netlify) talking directly to a backend (Render / Railway / VPS). If someone discovers the raw backend URL, they can bypass frontend controls, flood expensive endpoints, or abuse leaked credentials.

**CloudShield** puts a single, self-serve **Zero-Trust security gate** in front of all your backends:

| Concern | Plain FastAPI + JWT | With CloudShield |
|---|---|---|
| **Direct Backend Bypass** | Anyone with the backend URL hits it directly. | HMAC-SHA256 origin signing blocks direct calls (`403`). |
| **Bot & Flood Traffic** | Hits your app server and database first. | Redis rate limits (`429`, fail-closed `503`) + Mini Fail2Ban. |
| **Stolen Tokens / Keys** | Valid until JWT `exp`. | Live DB membership check + instant API key & `token_version` revocation. |
| **SSRF / DNS Rebinding** | Manual hardening per service. | DNS-pinned IP validation, private CIDR blocklist, HTTPS-only in prod. |
| **Multiple Projects** | Re-implement auth, CORS, cache & logging per repo. | One multi-tenant portal manages every app in isolated workspaces. |
| **Audit & Alerting** | Custom logging per backend. | Centralized IST audit trail, CSV export, charts & Discord/Telegram alerts. |

---

## Architecture & Request Pipeline

```mermaid
flowchart LR
  Client["Browser / SPA / Mobile"] -->|"HTTPS + X-API-Key or Bearer JWT"| GW

  subgraph GW["CloudShield Gateway (/g/:workspace_slug/*)"]
    direction TB
    L1["1. X-Request-Id & 6 MiB Size Cap"]
    L2["2. Kill Switch (503) & Mini Fail2Ban (403)"]
    L3["3. Strict Per-Workspace CORS Lock"]
    L4["4. Auth: SHA-256 API Key or PyJWT + Live Membership"]
    L5["5. Fail-Closed Redis Rate Limiter (429 / 503)"]
    L6["6. Priority Wildcard Default-Deny RBAC"]
    L7["7. Redis GET Edge Cache (X-Cache: HIT/MISS)"]
    L8["8. Circuit Breaker (CLOSED → OPEN → HALF_OPEN)"]
    L9["9. DNS-Pinned SSRF Guard + HMAC-SHA256 Signing"]
    L10["10. PostgreSQL Audit Log (IST) & Attack Alerts"]
    L1 --> L2 --> L3 --> L4 --> L5 --> L6 --> L7 --> L8 --> L9 --> L10
  end

  GW -->|"Primary (X-CloudShield-*)"| P["Primary Backend"]
  GW -.->|"Auto Failover (when OPEN)"| B["Backup Backend"]
```

---

## Features

### 🔐 Security Architecture
- **Portal Auth & Session Hardening:**
  - `HttpOnly; SameSite=Lax; Secure` cookies (zero tokens in `localStorage`) + CSRF `Origin`/`Referer` guard.
  - **Strict CSP (`script-src 'self'`, zero `'unsafe-inline'`)** with external `/static/dashboard.js` and `/static/home.js`, HTML escaping (`esc()`), `HSTS`, `nosniff`, `DENY`, `no-referrer`, `Permissions-Policy`, and `X-XSS-Protection: 0`.
  - **`PyJWT==2.15.1`** (`HS256`, migrated off `python-jose`/`ecdsa`) with **`token_version` instant revocation** ("Sign Out All Devices").
  - **Built-in Offline TOTP 2FA** (`pyotp` + pure-local `segno` inline SVG QR code — zero external QR/SMS/email APIs), pre-2FA challenge tokens rejected on protected routes, 90s Redis code-replay lock, and recovery-code fallback.
  - **One-Time Recovery Codes** (`XXXX-XXXX`, HMAC-SHA256 peppered with `SECRET_KEY`) for self-service password reset without email.
  - **Server-Side Strong Password Policy** (8+ chars, upper, lower, number, symbol, no username/email, common password blocklist), **zero-CAPTCHA anti-bot signup guard** (honeypot + form-fill timer), disposable-email blocking, **username-or-email login**, and **per-account Redis lockout (`423 Locked`, fail-closed `503` in prod)**.
- **Data & Secret Encryption at Rest:**
  - `cs_live_...` API keys stored solely as SHA-256 digests (constant-time compare, shown once in a dismissible modal).
  - Transparent **Fernet (`enc:v1:`, AES-128-CBC + HMAC-SHA256)** encryption at rest for `signing_secret`, `alert_webhook_url`, and `totp_secret` via SQLAlchemy `TypeDecorator` ([crypto.py](app/core/crypto.py)).
- **Gateway & Proxy Protection:**
  - **HMAC-SHA256 Origin Signing** (`X-CloudShield-Timestamp`, `X-CloudShield-Request-Id`, `X-CloudShield-Signature`) with a 30s replay window + Redis `consume_replay_nonce()` helper for intra-30s replay rejection.
  - **DNS-Pinning SSRF Protection:** Resolves upstream DNS freshly, blocks private/metadata CIDRs (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, etc.), and connects directly to the pinned IP while preserving `Host` and TLS `sni_hostname`.
  - Enforces HTTPS-only upstreams in production, validates cross-host `3xx` redirects, strips hop-by-hop/credential headers (optional per-workspace `forward_authorization`), caps request/response payloads at `6 MiB`, and blocks abusive IPs with **Mini Fail2Ban**.
  - **Live Security Posture Checker** (`GET /workspaces/{id}/security-check`): scores 6 controls **0–100 (Grade A–F)** including a live unsigned direct-bypass probe.

### ⚡ Resilience & Free-Tier Optimization
- **Circuit Breaker:** Redis-backed `CLOSED → OPEN → HALF_OPEN` state machine with manual reset.
- **Automatic Failover:** Routes traffic to an optional Backup Upstream URL (`X-CloudShield-Upstream: backup`) when the primary trips `OPEN` or times out.
- **Redis `GET` Edge Cache:** Per-workspace response caching (≤ 256 KB, isolated by workspace/role/auth hash) with `X-Cache: HIT/MISS` and one-click purge.
- **Keep-Alive Cold-Start Warmer:** Optional 12-minute ping to free-tier `/health` endpoints + manual **Warm Up Now** latency check.
- **One-Click Kill Switch:** Instant per-workspace `503 Maintenance Mode`.
- **Fail-Fast Redis:** `3s` socket connect/read timeouts prevent hung requests during outages.

### 📊 Observability & Developer Experience
- **Left-Sidebar Dashboard (`/dashboard`)** with Dark & Light mode (sun/moon toggle) and compact 2×2 Bento settings grid.
- **IST (`Asia/Kolkata`) Analytics & Audit Logs:** KPI summary cards, 12-hour traffic chart, top routes, live search/filter, **CSV export** (`timestamp_ist`), and **Recent Login Activity**.
- **Free Attack Alerts:** Discord & Telegram webhooks (SSRF-validated HTTPS, 5m cooldown, masked at rest, **Send Test Alert**).
- **Dynamic README Security Badge:** `GET /badge/{workspace_slug}.svg` displaying your workspace's live grade.

---

## Using the Hosted App (5-Step Quickstart)

1. Open [cloudshield-gateway-dho9.onrender.com/dashboard](https://cloudshield-gateway-dho9.onrender.com/dashboard), register, and save your **6 one-time recovery codes**.
2. Create a **Workspace** with your frontend origin (e.g., `https://my-app.vercel.app`) and rate limit.
3. Add your **Backend Origin** (HTTPS URL), **Route Policies** (default-deny RBAC), and generate a hashed **`cs_live_...` API Key**.
4. Point your frontend API base URL to `https://cloudshield-gateway-dho9.onrender.com/g/<your-slug>` and verify `200 OK`.
5. Copy the **FastAPI** or **Express.js** HMAC middleware from **Anti-Bypass (HMAC)** onto your backend so direct calls return `403`, then run **Security Check** to confirm **Grade A**.

---

## Self-Hosting & Local Setup

### 1. Clone & Run with Docker Compose

```bash
git clone https://github.com/Aniket-8314/CloudShield.git
cd CloudShield
docker compose up -d --build
```

- **Home & Docs:** `http://127.0.0.1:8000/`
- **Developer Dashboard:** `http://127.0.0.1:8000/dashboard`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/health`

### 2. Deploy on Render (Blueprint + Permanent PostgreSQL)

1. Create a free PostgreSQL database on [Neon](https://neon.tech) (recommended over expiring 30-day DBs) and copy its pooled connection string.
2. In [Render Dashboard](https://dashboard.render.com), click **New + → Blueprint** and connect this repository — Render reads [render.yaml](render.yaml) and provisions:
   - `cloudshield-gateway` (Docker Web Service, `ENV=production`, auto-generated `SECRET_KEY`, `/health` check)
   - `cloudshield-redis` (Key Value / Redis)
3. Set these Environment Variables on `cloudshield-gateway`:
   - `DATABASE_URL` — your Neon PostgreSQL URL (`postgres://` / `postgresql://` is auto-normalized for `psycopg` v3)
   - `ENCRYPTION_KEY` *(recommended)* — generate locally with:
     ```bash
     python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
     ```
4. *(Optional)* Point a free uptime monitor (e.g., cron-job.org) at `https://<your-service>.onrender.com/health` every 10–14 minutes to prevent free-tier cold starts.

### Key Environment Variables

| Variable | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | Prod | PostgreSQL URL (defaults to SQLite `./cloudshield.db` locally). |
| `REDIS_URL` | Prod | Redis URL (or `REDIS_HOST` / `REDIS_PORT` fallback). |
| `SECRET_KEY` | Prod | JWT signing & HMAC recovery-code pepper (startup blocks `"development-secret"` in prod). |
| `ENCRYPTION_KEY` | Recommended | Fernet key for app-layer DB secret encryption (derives from `SECRET_KEY` if unset). |
| `ENV` | Yes | `production` enforces HTTPS upstreams, HSTS, `Secure` cookies, and fail-closed lockout. |
| `DEV_ALLOW_LOCAL_UPSTREAM` | No | Must stay `false` in production (startup fails otherwise). |
| `CORS_ALLOW_ORIGINS` | No | Global CORS for control-plane endpoints (`/g/*` always uses per-workspace origins). |

---

## Running Tests & Security Audit

```bash
pip install -r requirements.txt
pytest -v
pip install pip-audit && pip-audit -r requirements.txt
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs two **blocking** jobs on every push & PR to `main`:
- **`tests`** — `36+` automated tests covering auth, password policy, anti-bot guards, account lockout, recovery codes, offline TOTP 2FA, `token_version` revocation, Fernet DB encryption, strict CSP, CSRF/HttpOnly cookies, DNS-pinning SSRF, HMAC signing & intra-30s replay nonce, workspace isolation, API keys, RBAC, rate limiting & Redis `503` outages, circuit breaker, failover, cache, Fail2Ban, Kill Switch, analytics, CSV export, and badges.
- **`security-audit`** — `pip-audit -r requirements.txt` verifying **0 known CVEs**.

---

## Tech Stack

- **Backend:** Python 3.11, FastAPI, Starlette, Uvicorn, SQLAlchemy 2.x, HTTPX, Pydantic v2
- **Database & Cache:** PostgreSQL (`psycopg` v3 on Neon; SQLite dev fallback), Redis 7
- **Security:** `PyJWT`, `bcrypt` (`passlib`), `cryptography` (Fernet), `pyotp` (TOTP), `segno` (local SVG QR), HMAC-SHA256, SHA-256
- **Frontend:** Zero-build HTML/CSS + strict-CSP external JS (`/static/home.js`, `/static/dashboard.js`)
- **Infra & CI:** Docker, Docker Compose, Render Blueprint ([render.yaml](render.yaml)), GitHub Actions (`pytest` + `pip-audit`)

---

## Project Structure

```text
CloudShield/
├── app/
│   ├── api/            # auth, workspaces, gateway (/g/*), audit, users, upstream, badges
│   ├── core/           # config, database (+ ensure_schema), redis, security, crypto, auth, seed
│   ├── middleware/     # request_id, security (CSP/HSTS), size_limit, error_handler
│   ├── models/         # user, workspace, membership, upstream, policy, api_key, audit
│   ├── services/       # proxy (DNS-pinned), signing, policy, rate_limiter, circuit_breaker,
│   │                   # response_cache, ip_ban, alerts, security_check, keep_alive, upstream_manager
│   ├── static/         # home.html, home.js, dashboard.html, dashboard.js
│   └── main.py         # FastAPI app, middleware wiring, /static mount & page routes
├── tests/              # 36+ integration & unit security tests
├── .github/workflows/  # CI (pytest + blocking pip-audit)
├── docker-compose.yml  # API + PostgreSQL + Redis local stack
├── Dockerfile
├── render.yaml
└── requirements.txt
```

---

## Realistic Capacity (Free-Tier Hosting)

On Render Free (0.1 vCPU, 512 MB RAM, 1 worker) + Neon Free (0.5 GB) + Redis Free (25 MB):
- **Total registered users:** comfortably handles **500–1,000+** (up to ~5,000+)
- **Gateway proxy throughput (`/g/*`):** ~**25–60 req/s**
- **Logins / sec (`bcrypt`):** ~**3–5 / s** (intentionally CPU-hardened)
- **Audit logs before cleanup:** ~**800k–1.2M rows**
- Upgrading to Render Starter (0.5 vCPU, 2 workers, always-on) scales comfortably to ~**150–300 req/s**.

---

## License

[MIT License](LICENSE)
